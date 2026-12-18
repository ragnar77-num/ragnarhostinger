import hmac
import json
import os
import re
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

PUBLIC_URL = os.environ.get("PUBLIC_URL", "https://ragnarhosting.onrender.com").rstrip("/")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "ragnar")
PING_INTERVAL = int(os.environ.get("PING_INTERVAL", "300"))
MAX_LOG_LINES = 800

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(MODULES_DIR, exist_ok=True)

app = Flask(__name__, static_folder=BASE_DIR)

PROCESSES = {}
PROCESS_OWNER = {}
PROCESS_LOGS = {}
PING_HISTORY = []
STATE_LOCK = threading.Lock()
DB_READY = False


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def short_time():
    return datetime.now().strftime("%H:%M:%S")


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=20, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db():
    global DB_READY
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    os.makedirs(MODULES_DIR, exist_ok=True)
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
    DB_READY = True


def ensure_db():
    if not DB_READY or not os.path.exists(DB_PATH):
        init_db()


def safe_json():
    try:
        return request.get_json(silent=True) or {}
    except Exception:
        return {}


def verify_admin_password(pw):
    if not pw:
        return False
    return hmac.compare_digest(str(pw), str(ADMIN_PASSWORD))


def append_log(file_id, line):
    with STATE_LOCK:
        arr = PROCESS_LOGS.setdefault(file_id, [])
        arr.append(f"[{short_time()}] {line}")
        if len(arr) > MAX_LOG_LINES:
            del arr[: len(arr) - MAX_LOG_LINES]


def get_file_owned(conn, file_id, user_id):
    if not user_id:
        return None
    return conn.execute(
        "SELECT * FROM files WHERE id = ? AND user_id = ?",
        (file_id, user_id),
    ).fetchone()


def reader_thread(file_id, proc):
    try:
        if proc.stdout:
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
            PROCESS_OWNER.pop(file_id, None)
        try:
            ensure_db()
            conn = get_db()
            conn.execute("UPDATE files SET status = 'durdu', pid = NULL WHERE id = ?", (file_id,))
            conn.commit()
            conn.close()
        except Exception:
            pass
        append_log(file_id, f"Process exited (code={code})")


def scan_file_content(path):
    patterns = [
        r"rm\s+-rf\s+/",
        r"mkfs\.",
        r":\(\)\{\s*:\|\:&\s*\};:",
        r"curl[^\n]*\|\s*(sh|bash)",
        r"wget[^\n]*\|\s*(sh|bash)",
    ]
    try:
        with open(path, "rb") as f:
            sample = f.read(524288).decode("utf-8", errors="ignore")
        for pat in patterns:
            if re.search(pat, sample, re.IGNORECASE):
                return "Zararli tespit edildi"
    except Exception:
        pass
    return "Temiz"


def ping_once():
    target = f"{PUBLIC_URL}/api/health"
    ts = now_str()
    status_text = "200 OK"
    try:
        req = urllib.request.Request(target, headers={"User-Agent": "RagnarKeepAlive/3.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            status_text = f"{resp.status} OK"
    except urllib.error.HTTPError as exc:
        status_text = f"HTTP {exc.code}"
    except urllib.error.URLError as exc:
        status_text = f"ERR ({exc.reason})"
    except Exception as exc:
        status_text = f"ERR ({exc})"
    with STATE_LOCK:
        PING_HISTORY.append({"time": ts, "url": target, "status": status_text})
        if len(PING_HISTORY) > 120:
            del PING_HISTORY[: len(PING_HISTORY) - 120]


def ping_worker():
    time.sleep(15)
    while True:
        ping_once()
        time.sleep(max(30, PING_INTERVAL))


@app.errorhandler(Exception)
def handle_any_exception(exc):
    if request.path.startswith("/api/"):
        return jsonify({"error": f"Sunucu hatasi: {exc}"}), 500
    return f"<h3>Ragnar Hosting Hatasi</h3><pre>{exc}</pre>", 500


@app.before_request
def guard_requests():
    ensure_db()
    if request.path.startswith("/api/admin") or request.path == "/api/health":
        return None
    if request.path.startswith("/api/"):
        try:
            conn = get_db()
            row = conn.execute("SELECT value FROM settings WHERE key = 'maintenance'").fetchone()
            conn.close()
            if row and row["value"] == "1":
                return jsonify({"error": "Sistem bakim modunda."}), 503
        except Exception:
            pass
    return None


@app.route("/")
def index():
    index_path = os.path.join(BASE_DIR, "index.html")
    if not os.path.exists(index_path):
        return "index.html bulunamadi.", 404
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/api/health")
def health():
    with STATE_LOCK:
        active = sum(1 for p in PROCESSES.values() if p.poll() is None)
    return jsonify({"ok": True, "service": "Ragnar Hosting", "time": now_str(), "active_bots": active})


@app.route("/api/auth/register", methods=["POST"])
def register():
    data = safe_json()
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if len(username) < 2 or "@" not in email or len(password) < 3:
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
    row = conn.execute(
        "SELECT id, username, email, created_at, banned, ram_mb, cpu_cores FROM users WHERE id = ?",
        (uid,),
    ).fetchone()
    conn.close()
    return jsonify({"user": dict(row)})


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = safe_json()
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
    user_id = (request.args.get("user_id") or "").strip()
    if not user_id:
        return jsonify({"error": "Yetkisiz erisim: user_id gerekli."}), 401
    conn = get_db()
    rows = conn.execute(
        "SELECT id, user_id, name, kind, size, uploaded_at, status, pid, token_masked, scan_result FROM files WHERE user_id = ? ORDER BY uploaded_at DESC",
        (user_id,),
    ).fetchall()
    conn.close()
    result = []
    for r in rows:
        item = dict(r)
        with STATE_LOCK:
            proc = PROCESSES.get(item["id"])
            if proc and proc.poll() is None and PROCESS_OWNER.get(item["id"]) == user_id:
                item["status"] = "calisiyor"
                item["pid"] = proc.pid
        result.append(item)
    return jsonify({"files": result})


@app.route("/api/files/upload", methods=["POST"])
def upload_file():
    user_id = (request.form.get("user_id") or "").strip()
    kind = (request.form.get("kind") or "bot").strip() or "bot"
    f = request.files.get("file")
    if not user_id or not f:
        return jsonify({"error": "Dosya veya kullanici eksik."}), 400
    safe_name = os.path.basename(f.filename or "bot.py").replace("..", "_")
    fid = str(uuid.uuid4())
    user_dir = os.path.join(UPLOAD_DIR, user_id)
    os.makedirs(user_dir, exist_ok=True)
    dest = os.path.join(user_dir, f"{fid}_{safe_name}")
    f.save(dest)
    size = os.path.getsize(dest)
    scan_res = scan_file_content(dest)
    uploaded_at = now_str()
    conn = get_db()
    conn.execute(
        "INSERT INTO files (id, user_id, name, kind, size, uploaded_at, status, scan_result, path) VALUES (?, ?, ?, ?, ?, ?, 'durdu', ?, ?)",
        (fid, user_id, safe_name, kind, size, uploaded_at, scan_res, dest),
    )
    conn.commit()
    row = conn.execute(
        "SELECT id, user_id, name, kind, size, uploaded_at, status, pid, token_masked, scan_result FROM files WHERE id = ?",
        (fid,),
    ).fetchone()
    conn.close()
    append_log(fid, f"[PRECHECK] Dosya izole dizine yuklendi: {safe_name} (Tarama: {scan_res})")
    return jsonify({"file": dict(row)})


@app.route("/api/files/<file_id>/replace", methods=["POST"])
def replace_file(file_id):
    user_id = (request.form.get("user_id") or "").strip()
    f = request.files.get("file")
    if not user_id or not f:
        return jsonify({"error": "Kullanici veya yeni dosya eksik."}), 400
    conn = get_db()
    row = get_file_owned(conn, file_id, user_id)
    if not row:
        conn.close()
        return jsonify({"error": "Dosya bulunamadi veya yetkiniz yok."}), 403
    safe_name = os.path.basename(f.filename or row["name"]).replace("..", "_")
    user_dir = os.path.join(UPLOAD_DIR, user_id)
    os.makedirs(user_dir, exist_ok=True)
    dest = os.path.join(user_dir, f"{file_id}_{safe_name}")
    f.save(dest)
    size = os.path.getsize(dest)
    scan_res = scan_file_content(dest)
    ts = now_str()
    conn.execute(
        "UPDATE files SET name = ?, size = ?, uploaded_at = ?, scan_result = ?, path = ? WHERE id = ? AND user_id = ?",
        (safe_name, size, ts, scan_res, dest, file_id, user_id),
    )
    conn.commit()
    updated = conn.execute(
        "SELECT id, user_id, name, kind, size, uploaded_at, status, pid, token_masked, scan_result FROM files WHERE id = ?",
        (file_id,),
    ).fetchone()
    conn.close()
    append_log(file_id, f"[REPLACE] Dosya degistirildi -> {safe_name} (Tarama: {scan_res})")
    return jsonify({"file": dict(updated)})


@app.route("/api/files/<file_id>/token", methods=["POST"])
def update_token(file_id):
    data = safe_json()
    user_id = (data.get("user_id") or "").strip()
    token = (data.get("token") or "").strip()
    if not user_id or not token:
        return jsonify({"error": "Kullanici veya token eksik."}), 400
    conn = get_db()
    if not get_file_owned(conn, file_id, user_id):
        conn.close()
        return jsonify({"error": "Yetkisiz islem."}), 403
    masked = token[:4] + "..." + token[-4:] if len(token) > 8 else "****"
    conn.execute("UPDATE files SET token_masked = ? WHERE id = ? AND user_id = ?", (masked, file_id, user_id))
    conn.commit()
    conn.close()
    append_log(file_id, f"[TOKEN] Token guncellendi ({masked})")
    return jsonify({"ok": True, "token_masked": masked})


@app.route("/api/files/<file_id>/scan", methods=["POST"])
def scan_file(file_id):
    data = safe_json()
    user_id = (data.get("user_id") or "").strip()
    conn = get_db()
    row = get_file_owned(conn, file_id, user_id)
    if not row:
        conn.close()
        return jsonify({"error": "Yetkisiz islem."}), 403
    res = scan_file_content(row["path"])
    conn.execute("UPDATE files SET scan_result = ? WHERE id = ? AND user_id = ?", (res, file_id, user_id))
    conn.commit()
    conn.close()
    append_log(file_id, f"[SCAN] Zararli dosya taramasi: {res}")
    return jsonify({"scan_result": res})


@app.route("/api/files/<file_id>/action", methods=["POST"])
def file_action(file_id):
    data = safe_json()
    user_id = (data.get("user_id") or "").strip()
    action = data.get("action")
    conn = get_db()
    row = get_file_owned(conn, file_id, user_id)
    if not row:
        conn.close()
        return jsonify({"error": "Yetkisiz islem."}), 403

    if action in ("stop", "restart"):
        with STATE_LOCK:
            proc = PROCESSES.get(file_id)
        if proc and proc.poll() is None:
            append_log(file_id, f"[PROC] Process durduruluyor (PID {proc.pid})...")
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
        conn.execute("UPDATE files SET status = 'durduruldu', pid = NULL WHERE id = ? AND user_id = ?", (file_id, user_id))
        conn.commit()
        append_log(file_id, "[STATUS] Durum: durduruldu")
        if action == "stop":
            conn.close()
            return jsonify({"status": "durduruldu", "pid": None})

    if action in ("start", "restart"):
        path = row["path"]
        if not os.path.exists(path):
            conn.close()
            return jsonify({"error": "Dosya diskte bulunamadi."}), 404
        user_mods = os.path.join(MODULES_DIR, user_id)
        os.makedirs(user_mods, exist_ok=True)
        append_log(file_id, f"[BOOT] Hedef: {row['name']} | Izole modul yolu hazirlaniyor...")
        append_log(file_id, f"[BOOT] Zararli kontrol: {row['scan_result']} | Subprocess baslatiliyor...")
        cmd = [sys.executable, "-u", path] if path.endswith(".py") else ["sh", path]
        env = os.environ.copy()
        env["PYTHONPATH"] = user_mods + os.pathsep + MODULES_DIR + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        if data.get("token"):
            env["BOT_TOKEN"] = str(data["token"])
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=os.path.dirname(path),
            env=env,
        )
        with STATE_LOCK:
            PROCESSES[file_id] = proc
            PROCESS_OWNER[file_id] = user_id
        threading.Thread(target=reader_thread, args=(file_id, proc), daemon=True).start()
        conn.execute("UPDATE files SET status = 'calisiyor', pid = ? WHERE id = ? AND user_id = ?", (proc.pid, file_id, user_id))
        conn.commit()
        conn.close()
        append_log(file_id, f"[BOOT] Process started (PID {proc.pid})")
        append_log(file_id, "[STATUS] Durum: calisiyor")
        return jsonify({"status": "calisiyor", "pid": proc.pid})

    conn.close()
    return jsonify({"error": "Gecersiz aksiyon."}), 400


@app.route("/api/files/<file_id>", methods=["DELETE"])
def delete_file(file_id):
    user_id = (request.args.get("user_id") or "").strip()
    conn = get_db()
    row = get_file_owned(conn, file_id, user_id)
    if not row:
        conn.close()
        return jsonify({"error": "Yetkisiz islem."}), 403
    with STATE_LOCK:
        proc = PROCESSES.pop(file_id, None)
        PROCESS_OWNER.pop(file_id, None)
    if proc and proc.poll() is None:
        proc.terminate()
    if row["path"] and os.path.exists(row["path"]):
        try:
            os.remove(row["path"])
        except OSError:
            pass
    conn.execute("DELETE FROM files WHERE id = ? AND user_id = ?", (file_id, user_id))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/files/<file_id>/logs", methods=["GET"])
def get_logs(file_id):
    user_id = (request.args.get("user_id") or "").strip()
    conn = get_db()
    row = get_file_owned(conn, file_id, user_id)
    conn.close()
    if not row:
        return jsonify({"error": "Yetkisiz erisim."}), 403
    with STATE_LOCK:
        lines = list(PROCESS_LOGS.get(file_id, []))
    return jsonify({"logs": lines})


@app.route("/api/modules/install", methods=["POST"])
def install_module():
    data = safe_json()
    user_id = (data.get("user_id") or "").strip()
    pkg = (data.get("module") or "").strip()
    if not user_id:
        return jsonify({"error": "Kullanici gerekli."}), 401
    if not re.match(r"^[A-Za-z0-9._-]+$", pkg):
        return jsonify({"error": "Gecersiz modul adi."}), 400
    user_mods = os.path.join(MODULES_DIR, user_id)
    os.makedirs(user_mods, exist_ok=True)
    proc = subprocess.Popen(
        [sys.executable, "-m", "pip", "install", "--target", user_mods, "--no-input", pkg],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    out, _ = proc.communicate(timeout=240)
    lines = [l for l in (out or "").splitlines() if l.strip()]
    return jsonify({"ok": proc.returncode == 0, "code": proc.returncode, "lines": lines})


@app.route("/api/user/ram", methods=["POST"])
def update_ram():
    data = safe_json()
    user_id = data.get("user_id")
    ram_mb = max(256, min(16384, int(data.get("ram_mb", 512))))
    conn = get_db()
    conn.execute("UPDATE users SET ram_mb = ? WHERE id = ?", (ram_mb, user_id))
    conn.commit()
    conn.close()
    return jsonify({"ram_mb": ram_mb})


@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    data = safe_json()
    if not verify_admin_password(data.get("password")):
        return jsonify({"error": "Hatali admin sifresi."}), 403
    conn = get_db()
    users = [dict(r) for r in conn.execute("SELECT id, username, email, password, created_at, banned, ram_mb, cpu_cores FROM users").fetchall()]
    files = [dict(r) for r in conn.execute("SELECT id, user_id, name, kind, size, status, pid, scan_result FROM files").fetchall()]
    row = conn.execute("SELECT value FROM settings WHERE key = 'maintenance'").fetchone()
    maint = bool(row and row["value"] == "1")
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
    data = safe_json()
    if not verify_admin_password(data.get("password")):
        return jsonify({"error": "Yetkisiz"}), 403
    val = "1" if data.get("enabled") else "0"
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('maintenance', ?)", (val,))
    conn.commit()
    conn.close()
    return jsonify({"maintenance": val == "1"})


@app.route("/api/admin/user/<user_id>/ban", methods=["POST"])
def admin_ban(user_id):
    data = safe_json()
    if not verify_admin_password(data.get("password")):
        return jsonify({"error": "Yetkisiz"}), 403
    banned = 1 if data.get("banned") else 0
    conn = get_db()
    conn.execute("UPDATE users SET banned = ? WHERE id = ?", (banned, user_id))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/user/<user_id>", methods=["DELETE"])
def admin_delete_user(user_id):
    if not verify_admin_password(request.headers.get("X-Admin-Pass")):
        return jsonify({"error": "Yetkisiz"}), 403
    conn = get_db()
    conn.execute("DELETE FROM files WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


init_db()
threading.Thread(target=ping_worker, daemon=True).start()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port, threaded=True)
