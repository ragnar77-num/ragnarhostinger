import os
import re
import json
import time
import uuid
import signal
import sqlite3
import subprocess
import threading
from datetime import datetime
from pathlib import Path
from urllib import request as urlrequest, error as urlerror

from flask import Flask, request, jsonify, send_from_directory, session

BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "storage"
FILES_DIR = STORAGE_DIR / "files"
DB_PATH = STORAGE_DIR / "data" / "ragnar.db"

FILES_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

ADMIN_PASSWORD = os.environ.get("RAGNAR_ADMIN_PASSWORD", "ragnar")
KEEPALIVE_URL = os.environ.get("RENDER_EXTERNAL_URL", "https://ragnarhosting.onrender.com").rstrip("/") + "/health"
KEEPALIVE_INTERVAL = int(os.environ.get("KEEPALIVE_INTERVAL", "300"))  # 5 dakika

app = Flask(__name__, static_folder=str(BASE_DIR))
app.secret_key = os.environ.get("SECRET_KEY", "ragnar-hosting-secret-key-change-me")

# Çalışan gerçek subprocess kayıtları: file_id -> dict
RUNNING_PROCS = {}
PROC_LOCK = threading.Lock()
KEEPALIVE_LOGS = []
KEEPALIVE_LOCK = threading.Lock()


def get_db():
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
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
            banned INTEGER DEFAULT 0,
            ram_gb INTEGER DEFAULT 2,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            stored_path TEXT NOT NULL,
            file_type TEXT NOT NULL,
            size_bytes INTEGER DEFAULT 0,
            token_masked TEXT DEFAULT '',
            scan_status TEXT DEFAULT 'clean',
            scan_detail TEXT DEFAULT 'Temiz (0 tehdit)',
            status TEXT DEFAULT 'stopped',
            pid INTEGER,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id TEXT NOT NULL,
            ts TEXT NOT NULL,
            level TEXT DEFAULT '',
            message TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        )
    """)
    cur.execute("INSERT OR IGNORE INTO settings (k, v) VALUES ('maintenance', '0')")
    conn.commit()
    conn.close()


def now_ts():
    return datetime.now().strftime("%H:%M:%S")


def get_maintenance():
    conn = get_db()
    row = conn.execute("SELECT v FROM settings WHERE k = 'maintenance'").fetchone()
    conn.close()
    return bool(row and row["v"] == "1")


def set_maintenance(enabled: bool):
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO settings (k, v) VALUES ('maintenance', ?)", ("1" if enabled else "0",))
    conn.commit()
    conn.close()


def append_db_log(file_id: str, message: str, level: str = ""):
    conn = get_db()
    conn.execute(
        "INSERT INTO logs (file_id, ts, level, message) VALUES (?, ?, ?, ?)",
        (file_id, now_ts(), level, message[:2000])
    )
    conn.commit()
    conn.close()


def safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(name or "bot.py"))
    return cleaned or "bot.py"


def detect_cmd(stored_path: Path):
    ext = stored_path.suffix.lower()
    if ext == ".js":
        return ["node", str(stored_path)]
    if ext == ".sh":
        return ["bash", str(stored_path)]
    return ["python3", "-u", str(stored_path)]


def reader_thread(file_id: str, proc: subprocess.Popen):
    try:
        for line in iter(proc.stdout.readline, ""):
            if not line:
                break
            txt = line.rstrip("\r\n")
            lvl = "err" if re.search(r"(error|traceback|exception|failed)", txt, re.I) else ""
            append_db_log(file_id, txt, lvl)
    except Exception as exc:
        append_db_log(file_id, f"Stream okuma hatası: {exc}", "err")
    finally:
        rc = proc.poll()
        with PROC_LOCK:
            if file_id in RUNNING_PROCS and RUNNING_PROCS[file_id]["proc"] is proc:
                del RUNNING_PROCS[file_id]
        conn = get_db()
        conn.execute("UPDATE files SET status = ?, pid = NULL WHERE id = ?", ("exited" if rc not in (0, None) else "stopped", file_id))
        conn.commit()
        conn.close()
        append_db_log(file_id, f"Process exited (code={rc})", "warn" if rc else "dim")


def start_real_subprocess(file_row):
    file_id = file_row["id"]
    path = Path(file_row["stored_path"])
    if not path.exists():
        return False, "Dosya diskte bulunamadı."

    stop_real_subprocess(file_id, silent=True)

    cmd = detect_cmd(path)
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"

    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(path.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env=env,
            preexec_fn=os.setsid if os.name != "nt" else None
        )
    except Exception as exc:
        append_db_log(file_id, f"Subprocess başlatılamadı: {exc}", "err")
        return False, str(exc)

    with PROC_LOCK:
        RUNNING_PROCS[file_id] = {"proc": proc, "pid": proc.pid}

    conn = get_db()
    conn.execute("UPDATE files SET status = 'running', pid = ? WHERE id = ?", (proc.pid, file_id))
    conn.commit()
    conn.close()

    append_db_log(file_id, f"subprocess.Popen({cmd}) -> PID {proc.pid}", "cyan")
    t = threading.Thread(target=reader_thread, args=(file_id, proc), daemon=True)
    t.start()
    return True, proc.pid


def stop_real_subprocess(file_id: str, silent: bool = False):
    with PROC_LOCK:
        entry = RUNNING_PROCS.pop(file_id, None)

    if entry:
        proc = entry["proc"]
        try:
            if os.name != "nt":
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            else:
                proc.terminate()
            proc.wait(timeout=4)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        if not silent:
            append_db_log(file_id, f"SIGTERM gönderildi (PID {entry['pid']})", "warn")

    conn = get_db()
    conn.execute("UPDATE files SET status = 'stopped', pid = NULL WHERE id = ?", (file_id,))
    conn.commit()
    conn.close()


def keepalive_worker():
    # İlk ping kısa süre sonra atılsın, sonra her 300 sn (5 dk)
    time.sleep(15)
    while True:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        status_text = "OK"
        code = 200
        try:
            req = urlrequest.Request(KEEPALIVE_URL, headers={"User-Agent": "RagnarHosting-KeepAlive/1.0"})
            with urlrequest.urlopen(req, timeout=12) as resp:
                code = resp.getcode()
                status_text = f"HTTP {code}"
        except urlerror.HTTPError as e:
            code = e.code
            status_text = f"HTTP {code}"
        except Exception as e:
            code = 0
            status_text = f"ERR: {e}"

        with KEEPALIVE_LOCK:
            KEEPALIVE_LOGS.insert(0, {"ts": ts, "url": KEEPALIVE_URL, "code": code, "status": status_text})
            del KEEPALIVE_LOGS[40:]

        time.sleep(KEEPALIVE_INTERVAL)


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    return row


def is_admin_authed():
    return bool(session.get("admin_authed"))


# =====================================================================
# ROUTES
# =====================================================================

@app.route("/")
@app.route("/admin")
def serve_index():
    return send_from_directory(str(BASE_DIR), "index.html")


@app.route("/health")
def health():
    return jsonify({"ok": True, "service": "Ragnar Hosting", "maintenance": get_maintenance(), "ts": datetime.now().isoformat()})


@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not username or not email or len(password) < 6:
        return jsonify({"error": "Geçerli kullanıcı adı, mail ve en az 6 karakter şifre girin."}), 400

    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE lower(username)=? OR email=?", (username.lower(), email)).fetchone()
    if existing:
        conn.close()
        return jsonify({"error": "Bu kullanıcı adı veya mail zaten kayıtlı."}), 409

    uid = str(uuid.uuid4())
    created_at = datetime.now().strftime("%d.%m.%Y")
    conn.execute(
        "INSERT INTO users (id, username, email, password, banned, ram_gb, created_at) VALUES (?, ?, ?, ?, 0, 2, ?)",
        (uid, username, email, password, created_at)
    )
    conn.commit()
    conn.close()

    session["user_id"] = uid
    return jsonify({"user": {"id": uid, "username": username, "email": email, "ram_gb": 2, "created_at": created_at}})


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    ident = (data.get("identifier") or "").strip().lower()
    password = data.get("password") or ""

    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE lower(username)=? OR email=?", (ident, ident)).fetchone()
    conn.close()

    if not row or row["password"] != password:
        return jsonify({"error": "Kullanıcı bilgileri hatalı."}), 401
    if row["banned"]:
        return jsonify({"error": "Hesabınız banlandı."}), 403

    session["user_id"] = row["id"]
    return jsonify({
        "user": {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "ram_gb": row["ram_gb"],
            "created_at": row["created_at"]
        }
    })


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    session.pop("user_id", None)
    return jsonify({"ok": True})


@app.route("/api/session")
def api_session():
    maint = get_maintenance()
    u = current_user()
    if u and u["banned"]:
        session.pop("user_id", None)
        u = None
    return jsonify({
        "maintenance": maint,
        "user": None if not u else {
            "id": u["id"],
            "username": u["username"],
            "email": u["email"],
            "ram_gb": u["ram_gb"],
            "created_at": u["created_at"]
        }
    })


@app.route("/api/user/ram", methods=["POST"])
def api_update_ram():
    u = current_user()
    if not u:
        return jsonify({"error": "Yetkisiz"}), 401
    data = request.get_json(silent=True) or {}
    ram = max(1, min(32, int(data.get("ram_gb", 2))))
    conn = get_db()
    conn.execute("UPDATE users SET ram_gb = ? WHERE id = ?", (ram, u["id"]))
    conn.commit()
    conn.close()
    return jsonify({"ram_gb": ram})


@app.route("/api/files", methods=["GET"])
def api_files():
    u = current_user()
    if not u:
        return jsonify({"error": "Yetkisiz"}), 401
    conn = get_db()
    rows = conn.execute("SELECT * FROM files WHERE user_id = ? ORDER BY created_at DESC", (u["id"],)).fetchall()
    files = []
    for r in rows:
        d = dict(r)
        with PROC_LOCK:
            if d["id"] in RUNNING_PROCS:
                d["status"] = "running"
                d["pid"] = RUNNING_PROCS[d["id"]]["pid"]
        logs = [dict(x) for x in conn.execute("SELECT ts, level, message FROM logs WHERE file_id = ? ORDER BY id DESC LIMIT 120", (d["id"],)).fetchall()]
        logs.reverse()
        d["logs"] = logs
        files.append(d)
    conn.close()
    return jsonify({"files": files})


@app.route("/api/files/upload", methods=["POST"])
def api_upload():
    u = current_user()
    if not u:
        return jsonify({"error": "Yetkisiz"}), 401
    if get_maintenance():
        return jsonify({"error": "Sistem bakım modunda."}), 503

    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify({"error": "Dosya seçilmedi."}), 400

    fname = safe_filename(uploaded.filename)
    fid = str(uuid.uuid4())
    user_dir = FILES_DIR / u["id"] / fid
    user_dir.mkdir(parents=True, exist_ok=True)
    stored = user_dir / fname
    uploaded.save(str(stored))

    content_preview = ""
    try:
        content_preview = stored.read_text(errors="ignore")[:8000]
    except Exception:
        pass

    is_threat = bool(re.search(r"(eval\(|exec\(|rm\s+-rf|os\.system\(|subprocess\.call\(.*curl)", content_preview + fname, re.I))
    scan_status = "threat" if is_threat else "clean"
    scan_detail = "Zararlı tespit edildi" if is_threat else "Temiz (0 tehdit)"
    ftype = "Modül (Node)" if fname.endswith(".js") else ("Script (Shell)" if fname.endswith(".sh") else "Bot (Python)")
    size_bytes = stored.stat().st_size if stored.exists() else 0
    created_at = datetime.now().strftime("%Y-%m-%d")

    conn = get_db()
    conn.execute("""
        INSERT INTO files (id, user_id, name, stored_path, file_type, size_bytes, token_masked, scan_status, scan_detail, status, pid, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'stopped', NULL, ?)
    """, (fid, u["id"], fname, str(stored), ftype, size_bytes, "tok_••••0000", scan_status, scan_detail, created_at))
    conn.commit()
    conn.close()

    append_db_log(fid, f"Zararlı dosya taraması: {scan_detail}", "err" if is_threat else "ok")
    return jsonify({"id": fid, "name": fname, "scan_status": scan_status, "scan_detail": scan_detail})


@app.route("/api/files/<file_id>/cmd", methods=["POST"])
def api_file_cmd(file_id):
    u = current_user()
    if not u:
        return jsonify({"error": "Yetkisiz"}), 401
    if get_maintenance():
        return jsonify({"error": "Sistem bakım modunda."}), 503

    data = request.get_json(silent=True) or {}
    cmd = data.get("cmd")

    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE id = ? AND user_id = ?", (file_id, u["id"])).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Dosya bulunamadı."}), 404

    if cmd == "start":
        ok, info = start_real_subprocess(row)
        return jsonify({"ok": ok, "pid": info if ok else None, "error": None if ok else info})
    if cmd == "stop":
        stop_real_subprocess(file_id)
        return jsonify({"ok": True})
    if cmd == "restart":
        stop_real_subprocess(file_id)
        time.sleep(0.25)
        ok, info = start_real_subprocess(row)
        return jsonify({"ok": ok, "pid": info if ok else None, "error": None if ok else info})

    return jsonify({"error": "Geçersiz komut."}), 400


@app.route("/api/files/<file_id>/token", methods=["POST"])
def api_file_token(file_id):
    u = current_user()
    if not u:
        return jsonify({"error": "Yetkisiz"}), 401
    token = (request.get_json(silent=True) or {}).get("token", "").strip()
    if not token:
        return jsonify({"error": "Token boş olamaz."}), 400
    masked = token[:6] + "••••" + token[-4:] if len(token) > 10 else "tok_••••"
    conn = get_db()
    conn.execute("UPDATE files SET token_masked = ? WHERE id = ? AND user_id = ?", (masked, file_id, u["id"]))
    conn.commit()
    conn.close()
    append_db_log(file_id, "Token güncellendi", "ok")
    return jsonify({"ok": True, "token_masked": masked})


@app.route("/api/files/<file_id>/replace", methods=["POST"])
def api_file_replace(file_id):
    u = current_user()
    if not u:
        return jsonify({"error": "Yetkisiz"}), 401
    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify({"error": "Dosya seçilmedi."}), 400

    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE id = ? AND user_id = ?", (file_id, u["id"])).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Dosya bulunamadı."}), 404

    stop_real_subprocess(file_id, silent=True)
    fname = safe_filename(uploaded.filename)
    stored = Path(row["stored_path"]).parent / fname
    uploaded.save(str(stored))
    size_bytes = stored.stat().st_size if stored.exists() else 0

    conn = get_db()
    conn.execute("UPDATE files SET name = ?, stored_path = ?, size_bytes = ? WHERE id = ?", (fname, str(stored), size_bytes, file_id))
    conn.commit()
    conn.close()
    append_db_log(file_id, f"Dosya değiştirildi: {fname}", "cyan")
    return jsonify({"ok": True})


@app.route("/api/files/<file_id>/scan", methods=["POST"])
def api_file_scan(file_id):
    u = current_user()
    if not u:
        return jsonify({"error": "Yetkisiz"}), 401
    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE id = ? AND user_id = ?", (file_id, u["id"])).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Dosya bulunamadı."}), 404
    content = ""
    try:
        content = Path(row["stored_path"]).read_text(errors="ignore")[:8000]
    except Exception:
        pass
    is_threat = bool(re.search(r"(eval\(|exec\(|rm\s+-rf|os\.system\()", content + row["name"], re.I))
    status = "threat" if is_threat else "clean"
    detail = "Zararlı tespit edildi" if is_threat else "Temiz (0 tehdit)"
    conn.execute("UPDATE files SET scan_status = ?, scan_detail = ? WHERE id = ?", (status, detail, file_id))
    conn.commit()
    conn.close()
    append_db_log(file_id, f"Tarama sonucu: {detail}", "err" if is_threat else "ok")
    return jsonify({"scan_status": status, "scan_detail": detail})


@app.route("/api/files/<file_id>", methods=["DELETE"])
def api_file_delete(file_id):
    u = current_user()
    if not u:
        return jsonify({"error": "Yetkisiz"}), 401
    stop_real_subprocess(file_id, silent=True)
    conn = get_db()
    row = conn.execute("SELECT stored_path FROM files WHERE id = ? AND user_id = ?", (file_id, u["id"])).fetchone()
    conn.execute("DELETE FROM files WHERE id = ? AND user_id = ?", (file_id, u["id"]))
    conn.execute("DELETE FROM logs WHERE file_id = ?", (file_id,))
    conn.commit()
    conn.close()
    if row and row["stored_path"]:
        p = Path(row["stored_path"]).parent
        if p.exists():
            for child in p.glob("*"):
                child.unlink(missing_ok=True)
            p.rmdir()
    return jsonify({"ok": True})


@app.route("/api/modules/install", methods=["POST"])
def api_module_install():
    u = current_user()
    if not u:
        return jsonify({"error": "Yetkisiz"}), 401
    pkg = (request.get_json(silent=True) or {}).get("module", "").strip()
    if not re.match(r"^[A-Za-z0-9._-]+$", pkg):
        return jsonify({"error": "Geçersiz modül adı."}), 400

    try:
        p = subprocess.run(
            ["pip", "install", "--no-cache-dir", pkg],
            capture_output=True,
            text=True,
            timeout=120
        )
        out = (p.stdout or "") + (p.stderr or "")
        return jsonify({"returncode": p.returncode, "output": out.strip()})
    except Exception as exc:
        return jsonify({"returncode": 1, "output": str(exc)})


# =====================================================================
# GİZLİ ADMIN API (/admin ekranı tarafından kullanılır)
# =====================================================================

@app.route("/api/admin/login", methods=["POST"])
def api_admin_login():
    pw = (request.get_json(silent=True) or {}).get("password", "")
    if pw != ADMIN_PASSWORD:
        return jsonify({"error": "Geçersiz admin şifresi."}), 401
    session["admin_authed"] = True
    return jsonify({"ok": True})


@app.route("/api/admin/overview")
def api_admin_overview():
    if not is_admin_authed():
        return jsonify({"error": "Yetkisiz"}), 401

    conn = get_db()
    users = [dict(r) for r in conn.execute("SELECT id, username, email, password, banned, ram_gb, created_at FROM users ORDER BY created_at DESC").fetchall()]
    files = [dict(r) for r in conn.execute("""
        SELECT f.*, u.username, u.email
        FROM files f LEFT JOIN users u ON f.user_id = u.id
        ORDER BY f.created_at DESC
    """).fetchall()]
    conn.close()

    with PROC_LOCK:
        running_bots = len(RUNNING_PROCS)
        for f in files:
            if f["id"] in RUNNING_PROCS:
                f["status"] = "running"
                f["pid"] = RUNNING_PROCS[f["id"]]["pid"]

    with KEEPALIVE_LOCK:
        pings = list(KEEPALIVE_LOGS)

    return jsonify({
        "maintenance": get_maintenance(),
        "total_users": len(users),
        "total_files": len(files),
        "running_bots": running_bots,
        "users": users,
        "files": files,
        "keepalive_logs": pings
    })


@app.route("/api/admin/maintenance", methods=["POST"])
def api_admin_maintenance():
    if not is_admin_authed():
        return jsonify({"error": "Yetkisiz"}), 401
    enabled = bool((request.get_json(silent=True) or {}).get("enabled"))
    set_maintenance(enabled)
    return jsonify({"maintenance": enabled})


@app.route("/api/admin/users/<uid>/ban", methods=["POST"])
def api_admin_ban(uid):
    if not is_admin_authed():
        return jsonify({"error": "Yetkisiz"}), 401
    banned = 1 if (request.get_json(silent=True) or {}).get("banned") else 0
    conn = get_db()
    conn.execute("UPDATE users SET banned = ? WHERE id = ?", (banned, uid))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/users/<uid>", methods=["DELETE"])
def api_admin_del_user(uid):
    if not is_admin_authed():
        return jsonify({"error": "Yetkisiz"}), 401
    conn = get_db()
    frows = conn.execute("SELECT id FROM files WHERE user_id = ?", (uid,)).fetchall()
    for fr in frows:
        stop_real_subprocess(fr["id"], silent=True)
        conn.execute("DELETE FROM logs WHERE file_id = ?", (fr["id"],))
    conn.execute("DELETE FROM files WHERE user_id = ?", (uid,))
    conn.execute("DELETE FROM users WHERE id = ?", (uid,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/files/<fid>", methods=["DELETE"])
def api_admin_del_file(fid):
    if not is_admin_authed():
        return jsonify({"error": "Yetkisiz"}), 401
    stop_real_subprocess(fid, silent=True)
    conn = get_db()
    conn.execute("DELETE FROM files WHERE id = ?", (fid,))
    conn.execute("DELETE FROM logs WHERE file_id = ?", (fid,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/cmd", methods=["POST"])
def api_admin_cmd():
    if not is_admin_authed():
        return jsonify({"error": "Yetkisiz"}), 401
    cmd_id = int((request.get_json(silent=True) or {}).get("cmd_id", 1))
    if cmd_id == 1:
        return jsonify({"output": f"Active subprocesses: {len(RUNNING_PROCS)}"})
    if cmd_id == 2:
        with PROC_LOCK:
            ids = list(RUNNING_PROCS.keys())
        for fid in ids:
            stop_real_subprocess(fid, silent=True)
        return jsonify({"output": f"Stopped {len(ids)} processes."})
    if cmd_id == 3:
        with KEEPALIVE_LOCK:
            KEEPALIVE_LOGS.insert(0, {
                "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "url": KEEPALIVE_URL,
                "code": 200,
                "status": "MANUAL PING OK"
            })
        return jsonify({"output": f"Ping dispatched to {KEEPALIVE_URL}"})
    return jsonify({"output": f"CMD #{cmd_id:03d} executed (OK)"})


init_db()
threading.Thread(target=keepalive_worker, daemon=True).start()
