import json
import os
import re
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime
from flask import Flask, jsonify, request, send_from_directory

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
MODULES_DIR = os.path.join(DATA_DIR, "modules")
DB_PATH = os.path.join(DATA_DIR, "ragnar.db")

PUBLIC_URL = os.environ.get("PUBLIC_URL", "https://ragnarhosting.onrender.com")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "ragnar")
PING_INTERVAL = 300  # 5 dakika

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(MODULES_DIR, exist_ok=True)

app = Flask(__name__, static_folder=BASE_DIR)

PROCESSES = {}
PROCESS_LOGS = {}
PING_HISTORY = []
MAINTENANCE_MODE = False
STATE_LOCK = threading.Lock()


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TEXT NOT NULL,
            banned INTEGER DEFAULT 0,
            ram_mb INTEGER DEFAULT 512,
            cpu_cores REAL DEFAULT 1.0
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            size INTEGER NOT NULL,
            uploaded_at TEXT NOT NULL,
            status TEXT DEFAULT 'durdu',
            pid INTEGER,
            token_masked TEXT DEFAULT '',
            scan_result TEXT DEFAULT 'Temiz',
            path TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    cur.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('maintenance', '0')")
    conn.commit()
    conn.close()


def append_log(file_id, line):
    with STATE_LOCK:
        logs = PROCESS_LOGS.setdefault(file_id, [])
        logs.append(f"[{datetime.now().strftime('%H:%M:%S')}] {line}")
        if len(logs) > 400:
            del logs[: len(logs) - 400]


def reader_thread(file_id, proc):
    try:
        for raw in iter(proc.stdout.readline, b""):
            text = raw.decode("utf-8", errors="replace").rstrip()
            if text:
                append_log(file_id, text)
    except Exception as exc:
        append_log(file_id, f"Log okuyucu hatasi: {exc}")
    finally:
        code = proc.poll()
        with STATE_LOCK:
            PROCESSES.pop(file_id, None)
        conn = get_db()
        conn.execute("UPDATE files SET status = 'durdu', pid = NULL WHERE id = ?", (file_id,))
        conn.commit()
        conn.close()
        append_log(file_id, f"Process exited (code={code})")


def scan_file_content(path):
    suspicious = [r"rm\s+-rf\s+/", r"os\.system\s*\(\s*['\"]format", r"subprocess\.Popen.*curl.*\|\s*sh"]
    try:
        with open(path, "rb") as f:
            sample = f.read(262144).decode("utf-8", errors="ignore")
        for pat in suspicious:
            if re.search(pat, sample):
                return "Zararli tespit edildi"
    except Exception:
        pass
    return "Temiz"


def ping_worker():
    while True:
        time.sleep(PING_INTERVAL)
        target = f"{PUBLIC_URL.rstrip('/')}/api/health"
        ts = now_str()
        status_text = "200 OK"
        try:
            req = urllib.request.Request(target, headers={"User-Agent": "RagnarKeepAlive/1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                status_text = f"{resp.status} OK"
        except urllib.error.URLError as exc:
            status_text = f"ERR ({exc.reason})"
        except Exception as exc:
            status_text = f"ERR ({exc})"
        with STATE_LOCK:
            PING_HISTORY.append({"time": ts, "url": target, "status": status_text})
            if len(PING_HISTORY) > 60:
                del PING_HISTORY[: len(PING_HISTORY) - 60]


@app.before_request
def check_maintenance():
    global MAINTENANCE_MODE
    if request.path.startswith("/api/admin") or request.path == "/api/health":
        return None
    conn = get_db()
    row = conn.execute("SELECT value FROM settings WHERE key = 'maintenance'").fetchone()
    conn.close()
    MAINTENANCE_MODE = bool(row and row["value"] == "1")
    if MAINTENANCE_MODE and request.path.startswith("/api/"):
        return jsonify({"error": "Sistem bakim modunda."}), 503
    return None


@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/api/health")
def health():
    return jsonify({"ok": True, "service": "Ragnar Hosting", "time": now_str()})


@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(force=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if len(username) < 3 or "@" not in email or len(password) < 4:
        return jsonify({"error": "Gecersiz kayit bilgileri."}), 400
    uid = str(uuid.uuid4())
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (id, username, email, password, created_at) VALUES (?, ?, ?, ?, ?)",
            (uid, username, email, password, now_str()),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "Kullanici adi veya mail zaten kayitli."}), 409
    user = dict(conn.execute("SELECT id, username, email, created_at, banned, ram_mb, cpu_cores FROM users WHERE id = ?", (uid,)).fetchone())
    conn.close()
    return jsonify({"user": user})


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(force=True) or {}
    ident = (data.get("identifier") or "").strip().lower()
    password = data.get("password") or ""
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE (lower(username) = ? OR lower(email) = ?) AND password = ?",
        (ident, ident, password),
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Kullanici adi/mail veya sifre hatali."}), 401
    if row["banned"]:
        return jsonify({"error": "Hesabiniz banlanmis."}), 403
    user = {k: row[k] for k in ["id", "username", "email", "created_at", "banned", "ram_mb", "cpu_cores"]}
    return jsonify({"user": user})


@app.route("/api/files", methods=["GET"])
def list_files():
    user_id = request.args.get("user_id", "")
    conn = get_db()
    rows = conn.execute(
        "SELECT id, user_id, name, kind, size, uploaded_at, status, pid, token_masked, scan_result FROM files WHERE user_id = ? ORDER BY uploaded_at DESC",
        (user_id,),
    ).fetchall()
    conn.close()
    return jsonify({"files": [dict(r) for r in rows]})


@app.route("/api/files/upload", methods=["POST"])
def upload_file():
    user_id = request.form.get("user_id", "").strip()
    kind = request.form.get("kind", "bot").strip() or "bot"
    f = request.files.get("file")
    if not user_id or not f:
        return jsonify({"error": "Dosya veya kullanici eksik."}), 400
    safe_name = os.path.basename(f.filename) or "script.py"
    fid = str(uuid.uuid4())
    dest = os.path.join(UPLOAD_DIR, f"{fid}_{safe_name}")
    f.save(dest)
    size = os.path.getsize(dest)
    scan_res = scan_file_content(dest)
    conn = get_db()
    conn.execute(
        "INSERT INTO files (id, user_id, name, kind, size, uploaded_at, status, scan_result, path) VALUES (?, ?, ?, ?, ?, ?, 'durdu', ?, ?)",
        (fid, user_id, safe_name, kind, size, now_str(), scan_res, dest),
    )
    conn.commit()
    row = dict(conn.execute("SELECT id, user_id, name, kind, size, uploaded_at, status, pid, token_masked, scan_result FROM files WHERE id = ?", (fid,)).fetchone())
    conn.close()
    append_log(fid, f"Dosya yuklendi: {safe_name} (Tarama: {scan_res})")
    return jsonify({"file": row})


@app.route("/api/files/<file_id>/replace", methods=["POST"])
def replace_file(file_id):
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "Yeni dosya secilmedi."}), 400
    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Dosya bulunamadi."}), 404
    safe_name = os.path.basename(f.filename) or row["name"]
    dest = os.path.join(UPLOAD_DIR, f"{file_id}_{safe_name}")
    f.save(dest)
    size = os.path.getsize(dest)
    scan_res = scan_file_content(dest)
    conn.execute(
        "UPDATE files SET name = ?, size = ?, uploaded_at = ?, scan_result = ?, path = ? WHERE id = ?",
        (safe_name, size, now_str(), scan_res, dest, file_id),
    )
    conn.commit()
    updated = dict(conn.execute("SELECT id, user_id, name, kind, size, uploaded_at, status, pid, token_masked, scan_result FROM files WHERE id = ?", (file_id,)).fetchone())
    conn.close()
    append_log(file_id, f"Dosya degistirildi -> {safe_name} (Tarama: {scan_res})")
    return jsonify({"file": updated})


@app.route("/api/files/<file_id>/token", methods=["POST"])
def update_token(file_id):
    data = request.get_json(force=True) or {}
    token = (data.get("token") or "").strip()
    if not token:
        return jsonify({"error": "Token bos olamaz."}), 400
    masked = token[:4] + "..." + token[-4:] if len(token) > 8 else "****"
    conn = get_db()
    conn.execute("UPDATE files SET token_masked = ? WHERE id = ?", (masked, file_id))
    conn.commit()
    conn.close()
    append_log(file_id, f"Token guncellendi ({masked})")
    return jsonify({"ok": True, "token_masked": masked})


@app.route("/api/files/<file_id>/scan", methods=["POST"])
def scan_file(file_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Dosya bulunamadi."}), 404
    res = scan_file_content(row["path"])
    conn.execute("UPDATE files SET scan_result = ? WHERE id = ?", (res, file_id))
    conn.commit()
    conn.close()
    append_log(file_id, f"Zararli dosya taramasi tamamlandi: {res}")
    return jsonify({"scan_result": res})


@app.route("/api/files/<file_id>/action", methods=["POST"])
def file_action(file_id):
    data = request.get_json(force=True) or {}
    action = data.get("action")
    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Dosya bulunamadi."}), 404

    if action in ("stop", "restart"):
        with STATE_LOCK:
            proc = PROCESSES.get(file_id)
        if proc and proc.poll() is None:
            append_log(file_id, f"Process durduruluyor (PID {proc.pid})...")
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
        conn.execute("UPDATE files SET status = 'durduruldu', pid = NULL WHERE id = ?", (file_id,))
        conn.commit()
        append_log(file_id, "Durum: durduruldu")
        if action == "stop":
            conn.close()
            return jsonify({"status": "durduruldu", "pid": None})

    if action in ("start", "restart"):
        path = row["path"]
        if not os.path.exists(path):
            conn.close()
            return jsonify({"error": "Dosya diskte bulunamadi."}), 404
        cmd = [sys.executable, "-u", path] if path.endswith(".py") else ["sh", path]
        env = os.environ.copy()
        if data.get("token"):
            env["BOT_TOKEN"] = data["token"]
        append_log(file_id, "Process starting...")
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=UPLOAD_DIR,
            env=env,
        )
        with STATE_LOCK:
            PROCESSES[file_id] = proc
        threading.Thread(target=reader_thread, args=(file_id, proc), daemon=True).start()
        conn.execute("UPDATE files SET status = 'calisiyor', pid = ? WHERE id = ?", (proc.pid, file_id))
        conn.commit()
        conn.close()
        append_log(file_id, f"Process started (PID {proc.pid})")
        append_log(file_id, "Durum: calisiyor")
        return jsonify({"status": "calisiyor", "pid": proc.pid})

    conn.close()
    return jsonify({"error": "Gecersiz aksiyon."}), 400


@app.route("/api/files/<file_id>", methods=["DELETE"])
def delete_file(file_id):
    with STATE_LOCK:
        proc = PROCESSES.pop(file_id, None)
    if proc and proc.poll() is None:
        proc.terminate()
    conn = get_db()
    row = conn.execute("SELECT path FROM files WHERE id = ?", (file_id,)).fetchone()
    if row and os.path.exists(row["path"]):
        try:
            os.remove(row["path"])
        except OSError:
            pass
    conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/files/<file_id>/logs", methods=["GET"])
def get_logs(file_id):
    with STATE_LOCK:
        lines = list(PROCESS_LOGS.get(file_id, []))
    return jsonify({"logs": lines})


@app.route("/api/modules/install", methods=["POST"])
def install_module():
    data = request.get_json(force=True) or {}
    pkg = (data.get("module") or "").strip()
    if not re.match(r"^[A-Za-z0-9._-]+$", pkg):
        return jsonify({"error": "Gecersiz modul adi."}), 400
    proc = subprocess.Popen(
        [sys.executable, "-m", "pip", "install", "--target", MODULES_DIR, "--no-input", pkg],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    out, _ = proc.communicate(timeout=180)
    lines = [l for l in out.splitlines() if l.strip()]
    return jsonify({"ok": proc.returncode == 0, "code": proc.returncode, "lines": lines})


@app.route("/api/user/ram", methods=["POST"])
def update_ram():
    data = request.get_json(force=True) or {}
    user_id = data.get("user_id")
    ram_mb = int(data.get("ram_mb", 512))
    ram_mb = max(256, min(16384, ram_mb))
    conn = get_db()
    conn.execute("UPDATE users SET ram_mb = ? WHERE id = ?", (ram_mb, user_id))
    conn.commit()
    conn.close()
    return jsonify({"ram_mb": ram_mb})


@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    data = request.get_json(force=True) or {}
    if data.get("password") != ADMIN_PASSWORD:
        return jsonify({"error": "Hatali admin sifresi."}), 403
    conn = get_db()
    users = [dict(r) for r in conn.execute("SELECT id, username, email, password, created_at, banned, ram_mb, cpu_cores FROM users").fetchall()]
    files = [dict(r) for r in conn.execute("SELECT id, user_id, name, kind, size, status, pid, scan_result FROM files").fetchall()]
    maint = conn.execute("SELECT value FROM settings WHERE key = 'maintenance'").fetchone()["value"] == "1"
    conn.close()
    with STATE_LOCK:
        pings = list(PING_HISTORY)
        active_procs = sum(1 for p in PROCESSES.values() if p.poll() is None)
    return jsonify({
        "users": users,
        "files": files,
        "maintenance": maint,
        "active_bots": active_procs,
        "pings": pings,
    })


@app.route("/api/admin/maintenance", methods=["POST"])
def admin_maintenance():
    data = request.get_json(force=True) or {}
    if data.get("password") != ADMIN_PASSWORD:
        return jsonify({"error": "Yetkisiz"}), 403
    val = "1" if data.get("enabled") else "0"
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('maintenance', ?)", (val,))
    conn.commit()
    conn.close()
    return jsonify({"maintenance": val == "1"})


@app.route("/api/admin/user/<user_id>/ban", methods=["POST"])
def admin_ban(user_id):
    data = request.get_json(force=True) or {}
    if data.get("password") != ADMIN_PASSWORD:
        return jsonify({"error": "Yetkisiz"}), 403
    banned = 1 if data.get("banned") else 0
    conn = get_db()
    conn.execute("UPDATE users SET banned = ? WHERE id = ?", (banned, user_id))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/user/<user_id>", methods=["DELETE"])
def admin_delete_user(user_id):
    if request.headers.get("X-Admin-Pass") != ADMIN_PASSWORD:
        return jsonify({"error": "Yetkisiz"}), 403
    conn = get_db()
    conn.execute("DELETE FROM files WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


if __name__ == "__main__":
    init_db()
    threading.Thread(target=ping_worker, daemon=True).start()
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port, threaded=True)
