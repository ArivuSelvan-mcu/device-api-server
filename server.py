import os
import re
import json
import hmac
import base64
import hashlib
import secrets
import sqlite3
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from functools import wraps
from contextlib import closing

from flask import Flask, request, jsonify, session, redirect, url_for, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken

# ---------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------
APP_SECRET = os.environ.get("SECRET_KEY")
if not APP_SECRET:
    raise RuntimeError("Set a stable SECRET_KEY environment variable in Render.")

app = Flask(__name__)
app.secret_key = APP_SECRET
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    MAX_CONTENT_LENGTH=1024 * 1024,
)

TZ = ZoneInfo("Asia/Kolkata")
DB_PATH = os.environ.get("DB_PATH", "/var/data/devices.db")
if os.environ.get("RENDER") != "true" and "DB_PATH" not in os.environ:
    DB_PATH = "devices.db"

# Derive a stable encryption key from SECRET_KEY. Do not change SECRET_KEY
# after deployment unless you intentionally want to lose access to encrypted
# credentials already stored in the database.
_fernet_key = base64.urlsafe_b64encode(
    hashlib.pbkdf2_hmac(
        "sha256", APP_SECRET.encode("utf-8"),
        b"device-api-credentials-v1", 200000, dklen=32
    )
)
cipher = Fernet(_fernet_key)


def current_time():
    """Store timestamps in sortable IST 24-hour format."""
    return datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")


def parse_timestamp(value):
    """Read current and legacy timestamp formats for cleanup."""
    if not value:
        return None
    value = str(value).strip()
    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %I:%M:%S %p",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%z",
    )
    for fmt in formats:
        try:
            dt = datetime.strptime(value, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=TZ)
            return dt.astimezone(TZ)
        except ValueError:
            pass
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=TZ)
        return dt.astimezone(TZ)
    except ValueError:
        return None


def get_db():
    folder = os.path.dirname(os.path.abspath(DB_PATH))
    os.makedirs(folder, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def hash_secret(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def secure_equal(a, b):
    return hmac.compare_digest(str(a), str(b))


def init_db():
    with closing(get_db()) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            token_hash TEXT NOT NULL,
            token_enc TEXT NOT NULL,
            registered_at TEXT NOT NULL,
            token_updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            message TEXT NOT NULL,
            content_type TEXT,
            received_at TEXT NOT NULL,
            FOREIGN KEY(device_id) REFERENCES devices(device_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_device_messages_device_time
            ON device_messages(device_id, received_at);
        CREATE INDEX IF NOT EXISTS idx_device_messages_time
            ON device_messages(received_at);
        CREATE TABLE IF NOT EXISTS general_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message TEXT NOT NULL,
            content_type TEXT,
            received_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_general_messages_time
            ON general_messages(received_at);
        """)
        defaults = {
            "admin_username": os.environ.get("ADMIN_USERNAME", "admin"),
            "admin_password_hash": generate_password_hash(
                os.environ.get("ADMIN_PASSWORD", "ChangeMe-Immediately-123!")
            ),
        }
        for key, value in defaults.items():
            db.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (key, value))

        existing = db.execute("SELECT value FROM settings WHERE key='admin_api_key_hash'").fetchone()
        if not existing:
            initial_key = os.environ.get("ADMIN_API_KEY") or secrets.token_urlsafe(32)
            db.execute("INSERT INTO settings(key,value) VALUES('admin_api_key_hash',?)", (hash_secret(initial_key),))
            db.execute("INSERT INTO settings(key,value) VALUES('admin_api_key_enc',?)", (cipher.encrypt(initial_key.encode()).decode(),))
            # Keep the initial key in Render logs only on first initialization.
            print("INITIAL ADMIN API KEY (save it securely):", initial_key)
        db.commit()
        db.close()


def setting(db, key):
    row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def set_setting(db, key, value):
    db.execute(
        "INSERT INTO settings(key,value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


def admin_key_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        supplied = request.headers.get("X-Admin-Key", "")
        with closing(get_db()) as db:
            expected = setting(db, "admin_api_key_hash")
        if not supplied or not expected or not secure_equal(hash_secret(supplied), expected):
            return jsonify(success=False, error="Invalid or missing X-Admin-Key"), 401
        return fn(*args, **kwargs)
    return wrapper


def device_token_required(fn):
    @wraps(fn)
    def wrapper(device_id, *args, **kwargs):
        supplied = request.headers.get("X-Device-Token", "")
        with closing(get_db()) as db:
            row = db.execute("SELECT token_hash FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if not row:
            return jsonify(success=False, error="Device is not registered"), 404
        if not supplied or not secure_equal(hash_secret(supplied), row["token_hash"]):
            return jsonify(success=False, error="Invalid or missing X-Device-Token"), 401
        return fn(device_id, *args, **kwargs)
    return wrapper


def read_message():
    if request.is_json:
        data = request.get_json(silent=True)
        if data is None:
            return None, "application/json"
        if isinstance(data, dict) and "message" in data:
            value = data["message"]
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False)
            return str(value), "application/json"
        return json.dumps(data, ensure_ascii=False), "application/json"
    raw = request.get_data(as_text=True)
    return raw, request.content_type or "text/plain"


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def health():
    return jsonify(
        success=True,
        service="Device Management API",
        time_ist=current_time(),
        endpoints={
            "register": "POST /api/register-device",
            "device_data": "POST /<device_id>/data",
            "general_string": "POST /api/post-string",
            "dashboard": "/dashboard",
        },
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        with closing(get_db()) as db:
            saved_user = setting(db, "admin_username")
            saved_hash = setting(db, "admin_password_hash")
        if username == saved_user and saved_hash and check_password_hash(saved_hash, password):
            session.clear()
            session["admin_logged_in"] = True
            session["admin_username"] = saved_user
            session.permanent = True
            return redirect(url_for("dashboard"))
        error = "Incorrect username or password"
    return render_template_string(LOGIN_HTML, error=error)


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/dashboard")
@login_required
def dashboard():
    return render_template_string(DASHBOARD_HTML, username=session.get("admin_username", "admin"))


@app.post("/api/register-device")
@admin_key_required
def register_device():
    data = request.get_json(silent=True) or {}
    device_id = str(data.get("device_id", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", device_id):
        return jsonify(success=False, error="device_id must be 1-64 characters: letters, numbers, _ or -"), 400
    token = secrets.token_urlsafe(32)
    stamp = current_time()
    with closing(get_db()) as db:
        try:
            db.execute(
                "INSERT INTO devices(device_id,token_hash,token_enc,registered_at,token_updated_at) VALUES(?,?,?,?,?)",
                (device_id, hash_secret(token), cipher.encrypt(token.encode()).decode(), stamp, stamp),
            )
            db.commit()
        except sqlite3.IntegrityError:
            return jsonify(success=False, error="Device ID already registered"), 409
    return jsonify(success=True, message="Device registered", device_id=device_id, device_token=token, registered_at=stamp), 201


@app.get("/api/devices")
@login_required
def list_devices():
    with closing(get_db()) as db:
        rows = db.execute("""
            SELECT d.device_id,d.registered_at,d.token_updated_at,
                   (SELECT COUNT(*) FROM device_messages m WHERE m.device_id=d.device_id) AS message_count,
                   (SELECT MAX(received_at) FROM device_messages m WHERE m.device_id=d.device_id) AS last_seen
            FROM devices d ORDER BY d.registered_at DESC
        """).fetchall()
    return jsonify(success=True, devices=[dict(r) for r in rows])


@app.get("/api/device/<device_id>")
@login_required
def get_device(device_id):
    with closing(get_db()) as db:
        row = db.execute("""
            SELECT d.device_id,d.registered_at,d.token_updated_at,
                   (SELECT COUNT(*) FROM device_messages m WHERE m.device_id=d.device_id) AS message_count,
                   (SELECT MAX(received_at) FROM device_messages m WHERE m.device_id=d.device_id) AS last_seen
            FROM devices d WHERE d.device_id=?
        """, (device_id,)).fetchone()
    if not row:
        return jsonify(success=False, error="Device not found"), 404
    return jsonify(success=True, device=dict(row))


@app.get("/api/device/<device_id>/reveal-token")
@login_required
def reveal_device_token(device_id):
    with closing(get_db()) as db:
        row = db.execute("SELECT token_enc FROM devices WHERE device_id=?", (device_id,)).fetchone()
    if not row:
        return jsonify(success=False, error="Device not found"), 404
    try:
        token = cipher.decrypt(row["token_enc"].encode()).decode()
    except InvalidToken:
        return jsonify(success=False, error="Token cannot be decrypted. Check SECRET_KEY."), 500
    return jsonify(success=True, device_id=device_id, token=token)


@app.post("/api/device/<device_id>/rotate-token")
@login_required
def rotate_device_token(device_id):
    token = secrets.token_urlsafe(32)
    stamp = current_time()
    with closing(get_db()) as db:
        cur = db.execute(
            "UPDATE devices SET token_hash=?,token_enc=?,token_updated_at=? WHERE device_id=?",
            (hash_secret(token), cipher.encrypt(token.encode()).decode(), stamp, device_id),
        )
        db.commit()
        if cur.rowcount == 0:
            return jsonify(success=False, error="Device not found"), 404
    return jsonify(success=True, device_id=device_id, device_token=token, token_updated_at=stamp)


@app.post("/<device_id>/data")
@device_token_required
def receive_device_data(device_id):
    message, content_type = read_message()
    if message is None or not message.strip():
        return jsonify(success=False, error="Request body is empty or invalid JSON"), 400
    stamp = current_time()
    with closing(get_db()) as db:
        cur = db.execute(
            "INSERT INTO device_messages(device_id,message,content_type,received_at) VALUES(?,?,?,?)",
            (device_id, message, content_type, stamp),
        )
        db.commit()
        message_id = cur.lastrowid
    return jsonify(success=True, message="Data received", id=message_id, device_id=device_id, received_at=stamp), 201


@app.get("/api/all-device-data")
@login_required
def all_device_data():
    device_id = request.args.get("device_id", "").strip()
    try:
        limit = max(1, min(int(request.args.get("limit", 500)), 2000))
    except ValueError:
        limit = 500
    with closing(get_db()) as db:
        if device_id:
            rows = db.execute(
                "SELECT id,device_id,message,content_type,received_at FROM device_messages WHERE device_id=? ORDER BY id DESC LIMIT ?",
                (device_id, limit),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT id,device_id,message,content_type,received_at FROM device_messages ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return jsonify(success=True, messages=[dict(r) for r in rows])


@app.post("/api/post-string")
def post_string():
    message, content_type = read_message()
    if message is None or not message.strip():
        return jsonify(success=False, error="Request body is empty or invalid JSON"), 400
    stamp = current_time()
    with closing(get_db()) as db:
        cur = db.execute(
            "INSERT INTO general_messages(message,content_type,received_at) VALUES(?,?,?)",
            (message, content_type, stamp),
        )
        db.commit()
    return jsonify(success=True, message="String received", id=cur.lastrowid, received_at=stamp), 201


@app.get("/api/general-messages")
@login_required
def general_messages():
    try:
        limit = max(1, min(int(request.args.get("limit", 500)), 2000))
    except ValueError:
        limit = 500
    with closing(get_db()) as db:
        rows = db.execute(
            "SELECT id,message,content_type,received_at FROM general_messages ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return jsonify(success=True, messages=[dict(r) for r in rows])


@app.post("/api/admin/cleanup")
@login_required
def cleanup_messages():
    data = request.get_json(silent=True) or {}
    action = data.get("action")
    with closing(get_db()) as db:
        if action == "device_all":
            db.execute("DELETE FROM device_messages")
            detail = "All device messages deleted"
        elif action == "general_all":
            db.execute("DELETE FROM general_messages")
            detail = "All general messages deleted"
        elif action == "device_one":
            device_id = str(data.get("device_id", "")).strip()
            db.execute("DELETE FROM device_messages WHERE device_id=?", (device_id,))
            detail = f"Messages deleted for {device_id}"
        elif action == "older":
            days = int(data.get("days", 30))
            if days not in (30, 60, 90, 180):
                return jsonify(success=False, error="days must be 30, 60, 90 or 180"), 400
            cutoff = datetime.now(TZ) - timedelta(days=days)
            device_rows = db.execute("SELECT id,received_at FROM device_messages").fetchall()
            general_rows = db.execute("SELECT id,received_at FROM general_messages").fetchall()
            device_ids = [r["id"] for r in device_rows if (parse_timestamp(r["received_at"]) and parse_timestamp(r["received_at"]) < cutoff)]
            general_ids = [r["id"] for r in general_rows if (parse_timestamp(r["received_at"]) and parse_timestamp(r["received_at"]) < cutoff)]
            if device_ids:
                db.executemany("DELETE FROM device_messages WHERE id=?", [(x,) for x in device_ids])
            if general_ids:
                db.executemany("DELETE FROM general_messages WHERE id=?", [(x,) for x in general_ids])
            detail = f"Deleted {len(device_ids)} device and {len(general_ids)} general messages older than {days} days"
        else:
            return jsonify(success=False, error="Unknown cleanup action"), 400
        db.commit()
    return jsonify(success=True, message=detail)


@app.get("/api/admin/credentials")
@login_required
def admin_credentials():
    with closing(get_db()) as db:
        username = setting(db, "admin_username")
        encrypted = setting(db, "admin_api_key_enc")
    try:
        key = cipher.decrypt(encrypted.encode()).decode()
    except (InvalidToken, AttributeError):
        key = None
    return jsonify(success=True, username=username, admin_api_key=key)


@app.post("/api/admin/rotate-key")
@login_required
def rotate_admin_key():
    key = secrets.token_urlsafe(36)
    with closing(get_db()) as db:
        set_setting(db, "admin_api_key_hash", hash_secret(key))
        set_setting(db, "admin_api_key_enc", cipher.encrypt(key.encode()).decode())
        db.commit()
    return jsonify(success=True, admin_api_key=key)


@app.post("/api/admin/change-username")
@login_required
def change_username():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", username):
        return jsonify(success=False, error="Username must be 3-40 characters"), 400
    with closing(get_db()) as db:
        set_setting(db, "admin_username", username)
        db.commit()
    session["admin_username"] = username
    return jsonify(success=True, username=username)


@app.post("/api/admin/change-password")
@login_required
def change_password():
    data = request.get_json(silent=True) or {}
    old = str(data.get("old_password", ""))
    new = str(data.get("new_password", ""))
    if len(new) < 12:
        return jsonify(success=False, error="New password must be at least 12 characters"), 400
    with closing(get_db()) as db:
        saved = setting(db, "admin_password_hash")
        if not saved or not check_password_hash(saved, old):
            return jsonify(success=False, error="Current password is incorrect"), 401
        set_setting(db, "admin_password_hash", generate_password_hash(new))
        db.commit()
    return jsonify(success=True, message="Password updated")


LOGIN_HTML = r"""
<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Device API Login</title><style>
*{box-sizing:border-box}body{margin:0;background:#eef2f7;font:15px Arial;color:#172033;display:grid;min-height:100vh;place-items:center}
.card{background:white;padding:30px;border-radius:14px;width:min(390px,92vw);box-shadow:0 8px 30px #14213d18}
h2{margin-top:0}input,button{width:100%;padding:12px;margin:8px 0;border:1px solid #cbd5e1;border-radius:8px;font-size:15px}
button{background:#175cd3;color:white;border:0;cursor:pointer}.err{color:#b42318}
</style></head><body><form class="card" method="post"><h2>Device API Dashboard</h2>
<p>Sign in to manage devices and messages.</p>{% if error %}<p class="err">{{error}}</p>{% endif %}
<input name="username" placeholder="Username" required autocomplete="username">
<input name="password" type="password" placeholder="Password" required autocomplete="current-password">
<button type="submit">Sign in</button></form></body></html>
"""


DASHBOARD_HTML = r"""
<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Device Management Dashboard</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f4f6fa;color:#172033;font:14px Arial,sans-serif}
header{background:#14213d;color:#fff;padding:16px 22px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
header a{color:#fff;text-decoration:none}.wrap{max-width:1400px;margin:auto;padding:20px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px}
.card,section{background:#fff;border:1px solid #e3e8ef;border-radius:12px;padding:16px;margin-bottom:16px;box-shadow:0 2px 8px #14213d08}
.stat{font-size:27px;font-weight:bold;margin-top:8px}h2{font-size:18px;margin:0 0 14px}
button,input,select{padding:9px 11px;border:1px solid #cbd5e1;border-radius:7px;font-size:13px}
button{background:#175cd3;color:white;border:0;cursor:pointer;margin:3px}button.secondary{background:#475467}button.danger{background:#b42318}
input{max-width:100%}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}
.tablewrap{overflow:auto}table{border-collapse:collapse;width:100%;min-width:720px}th,td{text-align:left;padding:10px;border-bottom:1px solid #eaecf0;vertical-align:top}th{background:#f9fafb}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0;font:12px Consolas,monospace;max-width:600px}
.muted{color:#667085}.secret{font-family:monospace;overflow-wrap:anywhere}.status{color:#067647}
#notice{position:sticky;top:0;background:#ecfdf3;padding:10px;display:none;z-index:2}
@media(max-width:600px){.wrap{padding:10px}header{padding:14px}}
</style></head><body>
<header><div><b>Device Management API</b><div style="font-size:12px;opacity:.8">Signed in as {{username}}</div></div><a href="/logout">Logout</a></header>
<div id="notice"></div><main class="wrap">
<div class="grid">
<div class="card">Registered devices<div class="stat" id="deviceCount">—</div></div>
<div class="card">Device messages<div class="stat" id="deviceMsgCount">—</div></div>
<div class="card">General messages<div class="stat" id="generalCount">—</div></div>
<div class="card">Dashboard time<div class="stat" style="font-size:19px" id="clock">—</div><small class="muted">India Standard Time</small></div>
</div>

<section><h2>Admin credentials</h2>
<div class="row"><span>Username:</span><b id="adminUser">—</b><input id="newUsername" placeholder="New username"><button onclick="changeUsername()">Update username</button></div>
<div class="row"><span>Admin API key:</span><span class="secret" id="adminKey">••••••••••••••••</span>
<button class="secondary" onclick="toggleAdminKey()">Show / hide</button><button onclick="copyText(adminKeyValue)">Copy</button><button class="danger" onclick="rotateAdminKey()">Regenerate key</button></div>
<div class="row"><input id="oldPassword" type="password" placeholder="Current password"><input id="newPassword" type="password" placeholder="New password (12+ chars)"><button onclick="changePassword()">Change password</button></div>
<p class="muted">Regenerating the admin key invalidates the previous key. Update your device-registration client.</p>
</section>

<section><h2>Register a device</h2><div class="row"><input id="deviceId" placeholder="Unique device ID (e.g. PICO001)"><button onclick="registerDevice()">Register device</button></div>
<div id="newTokenResult" class="secret"></div></section>

<section><h2>Registered devices</h2><div class="tablewrap"><table><thead><tr><th>Device ID</th><th>Registered (IST)</th><th>Last data (IST)</th><th>Messages</th><th>Device token</th><th>Actions</th></tr></thead><tbody id="devices"></tbody></table></div></section>

<section><h2>Device messages</h2><div class="row"><select id="deviceFilter"><option value="">All devices</option></select><input id="deviceLimit" type="number" min="1" max="2000" value="300"><button onclick="loadDeviceMessages()">Refresh</button></div>
<div class="tablewrap"><table><thead><tr><th>ID</th><th>Device</th><th>Received (IST)</th><th>Content</th></tr></thead><tbody id="deviceMessages"></tbody></table></div></section>

<section><h2>General string messages</h2><div class="row"><button onclick="loadGeneralMessages()">Refresh</button></div>
<div class="tablewrap"><table><thead><tr><th>ID</th><th>Received (IST)</th><th>Content</th></tr></thead><tbody id="generalMessages"></tbody></table></div></section>

<section><h2>Message cleanup</h2><div class="row"><button class="danger" onclick="cleanup('device_all')">Delete all device messages</button><button class="danger" onclick="cleanup('general_all')">Delete all general messages</button></div>
<div class="row"><select id="cleanupDevice"></select><button class="danger" onclick="cleanup('device_one')">Delete selected device messages</button>
<select id="cleanupDays"><option value="30">Older than 30 days</option><option value="60">Older than 60 days</option><option value="90">Older than 90 days</option><option value="180">Older than 180 days</option></select><button class="danger" onclick="cleanup('older')">Delete old messages</button></div>
<p class="muted">Cleanup deletes message records only; registered devices and credentials remain.</p></section>
</main>
<script>
let adminKeyValue='',adminKeyVisible=false,deviceCache=[];
const $=id=>document.getElementById(id);
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function notify(msg,bad=false){let n=$('notice');n.textContent=msg;n.style.display='block';n.style.background=bad?'#fef3f2':'#ecfdf3';n.style.color=bad?'#b42318':'#067647';setTimeout(()=>n.style.display='none',5000);}
async function api(url,opts={}){let r=await fetch(url,{credentials:'same-origin',...opts,headers:{'Content-Type':'application/json',...(opts.headers||{})}});let d=await r.json().catch(()=>({success:false,error:'Invalid server response'}));if(!r.ok||d.success===false)throw Error(d.error||('HTTP '+r.status));return d;}
function fmt(t){if(!t)return '—';let s=String(t);if(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(s)){let [date,time]=s.split(' ');let [y,m,d]=date.split('-').map(Number),[h,mi,se]=time.split(':').map(Number);return new Date(y,m-1,d,h,mi,se).toLocaleString('en-IN',{hour12:true});}let dt=new Date(s);return isNaN(dt)?s:dt.toLocaleString('en-IN',{hour12:true});}
async function loadCredentials(){let d=await api('/api/admin/credentials');$('adminUser').textContent=d.username;adminKeyValue=d.admin_api_key||'';$('adminKey').textContent=adminKeyVisible?adminKeyValue:'••••••••••••••••';}
function toggleAdminKey(){adminKeyVisible=!adminKeyVisible;$('adminKey').textContent=adminKeyVisible?adminKeyValue:'••••••••••••••••';}
async function copyText(t){if(!t)return notify('Nothing to copy',true);await navigator.clipboard.writeText(t);notify('Copied to clipboard');}
async function changeUsername(){try{let d=await api('/api/admin/change-username',{method:'POST',body:JSON.stringify({username:$('newUsername').value})});$('adminUser').textContent=d.username;$('newUsername').value='';notify('Username updated');}catch(e){notify(e.message,true)}}
async function changePassword(){try{let d=await api('/api/admin/change-password',{method:'POST',body:JSON.stringify({old_password:$('oldPassword').value,new_password:$('newPassword').value})});$('oldPassword').value='';$('newPassword').value='';notify(d.message);}catch(e){notify(e.message,true)}}
async function rotateAdminKey(){if(!confirm('Regenerate admin API key? The old key stops working immediately.'))return;try{let d=await api('/api/admin/rotate-key',{method:'POST'});adminKeyValue=d.admin_api_key;adminKeyVisible=true;$('adminKey').textContent=adminKeyValue;notify('Admin API key regenerated. Save the new key securely.');}catch(e){notify(e.message,true)}}
async function registerDevice(){let id=$('deviceId').value.trim();if(!id)return notify('Enter a device ID',true);try{let d=await api('/api/register-device',{method:'POST',headers:{'X-Admin-Key':adminKeyValue},body:JSON.stringify({device_id:id})});$('newTokenResult').textContent='Device: '+d.device_id+' | Token: '+d.device_token;$('deviceId').value='';notify('Device registered. Copy and save its token now.');await loadAll();}catch(e){notify(e.message,true)}}
async function revealToken(id){try{let d=await api('/api/device/'+encodeURIComponent(id)+'/reveal-token');alert('Device: '+id+'\\nToken: '+d.token); }catch(e){notify(e.message,true)}}
async function rotateToken(id){if(!confirm('Regenerate token for '+id+'? Existing firmware token will stop working.'))return;try{let d=await api('/api/device/'+encodeURIComponent(id)+'/rotate-token',{method:'POST'});alert('New token for '+id+':\\n'+d.device_token);notify('Token regenerated. Update the device firmware.');}catch(e){notify(e.message,true)}}
async function loadDevices(){let d=await api('/api/devices');deviceCache=d.devices;$('deviceCount').textContent=d.devices.length;$('devices').innerHTML=d.devices.map(x=>`<tr><td><b>${esc(x.device_id)}</b></td><td>${esc(fmt(x.registered_at))}</td><td>${esc(fmt(x.last_seen))}</td><td>${x.message_count}</td><td>•••••••• <button class="secondary" onclick="revealToken('${esc(x.device_id)}')">👁</button></td><td><button onclick="rotateToken('${esc(x.device_id)}')">Regenerate token</button></td></tr>`).join('')||'<tr><td colspan="6">No devices registered</td></tr>';
let options='<option value="">All devices</option>'+d.devices.map(x=>`<option value="${esc(x.device_id)}">${esc(x.device_id)}</option>`).join('');let old=$('deviceFilter').value;$('deviceFilter').innerHTML=options;$('deviceFilter').value=old;$('cleanupDevice').innerHTML=d.devices.map(x=>`<option value="${esc(x.device_id)}">${esc(x.device_id)}</option>`).join('');}
async function loadDeviceMessages(){let q=new URLSearchParams({limit:$('deviceLimit').value||300});if($('deviceFilter').value)q.set('device_id',$('deviceFilter').value);let d=await api('/api/all-device-data?'+q);$('deviceMessages').innerHTML=d.messages.map(x=>`<tr><td>${x.id}</td><td>${esc(x.device_id)}</td><td>${esc(fmt(x.received_at))}</td><td><pre>${esc(x.message)}</pre></td></tr>`).join('')||'<tr><td colspan="4">No messages</td></tr>';$('deviceMsgCount').textContent=d.messages.length;}
async function loadGeneralMessages(){let d=await api('/api/general-messages?limit=500');$('generalMessages').innerHTML=d.messages.map(x=>`<tr><td>${x.id}</td><td>${esc(fmt(x.received_at))}</td><td><pre>${esc(x.message)}</pre></td></tr>`).join('')||'<tr><td colspan="3">No messages</td></tr>';$('generalCount').textContent=d.messages.length;}
async function cleanup(action){let body={action};if(action==='device_one'){body.device_id=$('cleanupDevice').value;if(!body.device_id)return notify('No device selected',true);}if(action==='older')body.days=Number($('cleanupDays').value);if(!confirm('This permanently deletes the selected messages. Continue?'))return;try{let d=await api('/api/admin/cleanup',{method:'POST',body:JSON.stringify(body)});notify(d.message);await loadAll();}catch(e){notify(e.message,true)}}
async function loadAll(){try{await Promise.all([loadCredentials(),loadDevices(),loadDeviceMessages(),loadGeneralMessages()]);}catch(e){notify(e.message,true)}}
function tick(){$('clock').textContent=new Date().toLocaleTimeString('en-IN',{hour12:true});}
tick();loadAll();setInterval(tick,1000);setInterval(loadAll,15000);
</script></body></html>
"""


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)

