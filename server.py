
import os
import re
import json
import hmac
import sqlite3
import secrets
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, request, jsonify, session, redirect,
    url_for, render_template_string
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "")

if not app.secret_key:
    raise RuntimeError("Set SECRET_KEY in Render for session security.")

DB_PATH = os.environ.get("DB_PATH", "/tmp/devices.db")


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

def db():
    folder = os.path.dirname(DB_PATH)
    if folder:
        os.makedirs(folder, exist_ok=True)

    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_secret(value):
    import hashlib
    return hashlib.sha256(value.encode()).hexdigest()


def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL,
                registered_at TEXT NOT NULL,
                token_updated_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS device_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                message TEXT NOT NULL,
                content_type TEXT,
                received_at TEXT NOT NULL,
                FOREIGN KEY(device_id) REFERENCES devices(device_id)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS general_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                content_type TEXT,
                received_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_device_messages
            ON device_messages(device_id, id)
        """)

        # Initial admin setup: environment variables are needed only
        # when creating the database for the first time.
        exists = conn.execute(
            "SELECT value FROM settings WHERE key='admin_username'"
        ).fetchone()

        if not exists:
            username = os.environ.get("ADMIN_USERNAME", "")
            password = os.environ.get("ADMIN_PASSWORD", "")
            api_key = os.environ.get("ADMIN_API_KEY", "")

            if not username or not password or not api_key:
                raise RuntimeError(
                    "First setup requires ADMIN_USERNAME, "
                    "ADMIN_PASSWORD and ADMIN_API_KEY in Render."
                )

            values = {
                "admin_username": username,
                "admin_password_hash": generate_password_hash(password),
                "admin_api_key_hash": hash_secret(api_key)
            }

            for key, value in values.items():
                conn.execute(
                    "INSERT INTO settings(key,value) VALUES(?,?)",
                    (key, value)
                )


def get_setting(key):
    with db() as conn:
        row = conn.execute(
            "SELECT value FROM settings WHERE key=?", (key,)
        ).fetchone()
    return row["value"] if row else None


def set_setting(key, value):
    with db() as conn:
        conn.execute("""
            INSERT INTO settings(key,value) VALUES(?,?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
        """, (key, value))


init_db()


# --------------------------------------------------
# AUTHENTICATION
# --------------------------------------------------

def admin_login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            return jsonify({
                "status": False,
                "message": "Login required."
            }), 401
        return func(*args, **kwargs)
    return wrapper


def admin_key_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        supplied = request.headers.get("X-Admin-Key", "")
        expected = get_setting("admin_api_key_hash") or ""

        if not supplied or not hmac.compare_digest(
            hash_secret(supplied), expected
        ):
            return jsonify({
                "status": False,
                "message": "Invalid admin API key."
            }), 401

        return func(*args, **kwargs)
    return wrapper


def device_token_required(func):
    @wraps(func)
    def wrapper(device_id, *args, **kwargs):
        supplied = request.headers.get("X-Device-Token", "")

        with db() as conn:
            row = conn.execute(
                "SELECT token_hash FROM devices WHERE device_id=?",
                (device_id,)
            ).fetchone()

        if not row:
            return jsonify({
                "status": False,
                "message": "Device not registered."
            }), 404

        if not supplied or not hmac.compare_digest(
            hash_secret(supplied), row["token_hash"]
        ):
            return jsonify({
                "status": False,
                "message": "Invalid device token."
            }), 401

        return func(device_id, *args, **kwargs)
    return wrapper


def read_message():
    if request.is_json:
        data = request.get_json(silent=True)
        if data is None:
            return None

        if isinstance(data, dict) and "message" in data:
            value = data["message"]
            return value if isinstance(value, str) else json.dumps(value)

        return json.dumps(data, ensure_ascii=False)

    return request.get_data(as_text=True) or None


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.route("/")
def home():
    return jsonify({
        "status": True,
        "message": "Device Management API is running.",
        "dashboard": "/dashboard"
    })


# --------------------------------------------------
# LOGIN AND LOGOUT
# --------------------------------------------------

LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
<title>Admin Login</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font-family:Arial;background:#f1f5f9;display:grid;
place-items:center;min-height:100vh;margin:0}
.box{background:white;padding:30px;border-radius:12px;
width:min(340px,85vw);box-shadow:0 4px 20px #0001}
input,button{width:100%;box-sizing:border-box;padding:12px;
margin-top:12px;border-radius:6px}
input{border:1px solid #cbd5e1}
button{background:#2563eb;color:white;border:0;cursor:pointer}
.error{color:#dc2626}
</style>
</head>
<body>
<form class="box" method="post">
<h2>Device Management</h2>
<p>Administrator Login</p>
{% if error %}<p class="error">{{error}}</p>{% endif %}
<input name="username" placeholder="Admin username" required>
<input name="password" type="password"
placeholder="Admin password" required>
<button type="submit">Login</button>
</form>
</body>
</html>
"""


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        stored_username = get_setting("admin_username")
        stored_password = get_setting("admin_password_hash")

        if (
            stored_username
            and hmac.compare_digest(username, stored_username)
            and stored_password
            and check_password_hash(stored_password, password)
        ):
            session.clear()
            session["logged_in"] = True
            return redirect(url_for("dashboard"))

        return render_template_string(
            LOGIN_HTML, error="Invalid username or password."
        )

    return render_template_string(LOGIN_HTML, error="")


@app.route("/logout", methods=["POST"])
@admin_login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
def dashboard():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template_string(DASHBOARD_HTML)


# --------------------------------------------------
# REGISTER DEVICE
# --------------------------------------------------

@app.route("/api/register-device", methods=["POST"])
@admin_key_required
def register_device():
    data = request.get_json(silent=True) or {}
    device_id = str(data.get("device_id", "")).strip()

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", device_id):
        return jsonify({
            "status": False,
            "message": "Invalid device_id."
        }), 400

    token = secrets.token_urlsafe(32)
    timestamp = now()

    try:
        with db() as conn:
            conn.execute("""
                INSERT INTO devices(
                    device_id, token_hash, registered_at, token_updated_at
                ) VALUES(?,?,?,?)
            """, (device_id, hash_secret(token), timestamp, timestamp))
    except sqlite3.IntegrityError:
        return jsonify({
            "status": False,
            "message": "Device already registered.",
            "device_id": device_id
        }), 409

    return jsonify({
        "status": True,
        "message": "Device registered successfully.",
        "device_id": device_id,
        "data_url": f"/{device_id}/data",
        "device_token": token,
        "note": "Save this token. It will not be shown again."
    }), 201


# --------------------------------------------------
# DEVICE LIST
# --------------------------------------------------

@app.route("/api/devices")
@admin_login_required
def devices():
    with db() as conn:
        rows = conn.execute("""
            SELECT d.device_id, d.registered_at, d.token_updated_at,
                   COUNT(m.id) AS total_messages,
                   MAX(m.received_at) AS last_received_at
            FROM devices d
            LEFT JOIN device_messages m ON d.device_id=m.device_id
            GROUP BY d.device_id
            ORDER BY d.registered_at DESC
        """).fetchall()

    return jsonify({
        "status": True,
        "total_devices": len(rows),
        "devices": [{
            "device_id": r["device_id"],
            "registered_at": r["registered_at"],
            "token_updated_at": r["token_updated_at"],
            "data_url": f"/{r['device_id']}/data",
            "total_messages": r["total_messages"],
            "last_received_at": r["last_received_at"]
        } for r in rows]
    })


# --------------------------------------------------
# DEVICE DETAILS
# --------------------------------------------------

@app.route("/api/device/<device_id>")
@admin_login_required
def device_details(device_id):
    with db() as conn:
        row = conn.execute("""
            SELECT device_id, registered_at, token_updated_at
            FROM devices WHERE device_id=?
        """, (device_id,)).fetchone()

    if not row:
        return jsonify({"status": False, "message": "Device not found."}), 404

    return jsonify({
        "status": True,
        "device": dict(row),
        "data_url": f"/{device_id}/data"
    })


# --------------------------------------------------
# DEVICE TOKEN REGENERATION
# --------------------------------------------------

@app.route("/api/device/<device_id>/rotate-token", methods=["POST"])
@admin_login_required
def rotate_device_token(device_id):
    token = secrets.token_urlsafe(32)
    timestamp = now()

    with db() as conn:
        cursor = conn.execute("""
            UPDATE devices
            SET token_hash=?, token_updated_at=?
            WHERE device_id=?
        """, (hash_secret(token), timestamp, device_id))

    if cursor.rowcount == 0:
        return jsonify({"status": False, "message": "Device not found."}), 404

    return jsonify({
        "status": True,
        "device_id": device_id,
        "device_token": token,
        "message": "New token generated. Save it now."
    })


# --------------------------------------------------
# RECEIVE DEVICE DATA
# --------------------------------------------------

@app.route("/<device_id>/data", methods=["POST"])
@device_token_required
def receive_data(device_id):
    message = read_message()

    if message is None or message == "":
        return jsonify({"status": False, "message": "Empty request body."}), 400

    timestamp = now()

    with db() as conn:
        cursor = conn.execute("""
            INSERT INTO device_messages(
                device_id, message, content_type, received_at
            ) VALUES(?,?,?,?)
        """, (device_id, message, request.content_type, timestamp))

    return jsonify({
        "status": True,
        "message": "Device data received successfully.",
        "id": cursor.lastrowid,
        "device_id": device_id,
        "received_at": timestamp
    }), 201


# --------------------------------------------------
# ALL DEVICE DATA
# --------------------------------------------------

@app.route("/api/all-device-data")
@admin_login_required
def all_device_data():
    device_id = request.args.get("device_id", "").strip()

    try:
        limit = max(1, min(int(request.args.get("limit", 1000)), 5000))
    except ValueError:
        limit = 1000

    with db() as conn:
        if device_id:
            rows = conn.execute("""
                SELECT id, device_id, message, content_type, received_at
                FROM device_messages WHERE device_id=?
                ORDER BY id DESC LIMIT ?
            """, (device_id, limit)).fetchall()
        else:
            rows = conn.execute("""
                SELECT id, device_id, message, content_type, received_at
                FROM device_messages ORDER BY id DESC LIMIT ?
            """, (limit,)).fetchall()

    return jsonify({
        "status": True,
        "total_returned": len(rows),
        "messages": [dict(r) for r in rows]
    })


# --------------------------------------------------
# EXISTING GENERAL STRING API
# --------------------------------------------------

@app.route("/api/post-string", methods=["POST"])
def post_string():
    message = read_message()

    if message is None or message == "":
        return jsonify({"status": False, "message": "Empty request body."}), 400

    timestamp = now()

    with db() as conn:
        cursor = conn.execute("""
            INSERT INTO general_messages(message, content_type, received_at)
            VALUES(?,?,?)
        """, (message, request.content_type, timestamp))

    return jsonify({
        "status": True,
        "message": "String received successfully.",
        "id": cursor.lastrowid,
        "received_at": timestamp
    }), 201


@app.route("/api/general-messages")
@admin_login_required
def general_messages():
    with db() as conn:
        rows = conn.execute("""
            SELECT id, message, content_type, received_at
            FROM general_messages ORDER BY id DESC LIMIT 1000
        """).fetchall()

    return jsonify({"status": True, "messages": [dict(r) for r in rows]})


# --------------------------------------------------
# ADMIN CREDENTIAL MANAGEMENT
# --------------------------------------------------

@app.route("/api/admin/credentials")
@admin_login_required
def admin_credentials():
    return jsonify({
        "status": True,
        "admin_username": get_setting("admin_username"),
        "admin_password": "Stored securely; cannot be retrieved.",
        "admin_api_key": "Stored securely; cannot be retrieved.",
        "admin_api_key_status": "Active"
    })


@app.route("/api/admin/change-username", methods=["POST"])
@admin_login_required
def change_username():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()

    if not username or len(username) > 100:
        return jsonify({"status": False, "message": "Enter a valid username."}), 400

    set_setting("admin_username", username)

    return jsonify({
        "status": True,
        "message": "Admin username updated.",
        "admin_username": username
    })


@app.route("/api/admin/change-password", methods=["POST"])
@admin_login_required
def change_password():
    data = request.get_json(silent=True) or {}
    current = str(data.get("current_password", ""))
    new = str(data.get("new_password", ""))

    stored = get_setting("admin_password_hash")

    if not stored or not check_password_hash(stored, current):
        return jsonify({"status": False, "message": "Current password is incorrect."}), 401

    if len(new) < 12:
        return jsonify({
            "status": False,
            "message": "New password must contain at least 12 characters."
        }), 400

    set_setting("admin_password_hash", generate_password_hash(new))

    return jsonify({
        "status": True,
        "message": "Admin password updated successfully."
    })


@app.route("/api/admin/rotate-api-key", methods=["POST"])
@admin_login_required
def rotate_admin_api_key():
    new_key = secrets.token_urlsafe(48)
    set_setting("admin_api_key_hash", hash_secret(new_key))

    return jsonify({
        "status": True,
        "message": "New admin API key generated. Save it now.",
        "admin_api_key": new_key
    })


# --------------------------------------------------
# DASHBOARD PAGE
# --------------------------------------------------

DASHBOARD_HTML = r"""
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Device Management Dashboard</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f1f5f9;color:#0f172a;font-family:Arial}
header{background:#0f172a;color:white;padding:18px 24px;
display:flex;justify-content:space-between;align-items:center;gap:12px}
main{max-width:1450px;margin:auto;padding:20px}
.panel,.card{background:white;border-radius:10px;padding:18px;
margin-bottom:18px;box-shadow:0 2px 10px #0000000a}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px}
.card p{color:#64748b;margin:0 0 10px}
.card h2{margin:0}
h3{margin-top:0}
input,select{padding:10px;border:1px solid #cbd5e1;border-radius:6px;
margin:5px;max-width:100%}
button{padding:10px 14px;border:0;border-radius:6px;cursor:pointer;
background:#2563eb;color:white;margin:4px}
.danger{background:#dc2626}
.green{background:#15803d}
.gray{background:#475569}
.tablewrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;min-width:700px}
td,th{padding:11px;text-align:left;border-bottom:1px solid #e2e8f0;
vertical-align:top}
th{background:#f8fafc}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0;max-width:500px}
.secret{font-family:monospace;overflow-wrap:anywhere}
.notice{padding:12px;background:#fff7ed;border-radius:7px;color:#9a3412}
#status{color:#64748b}
@media(max-width:600px){main{padding:10px}header{padding:14px}}
</style>
</head>
<body>
<header>
<h2>Device Management</h2>
<form method="post" action="/logout">
<button class="danger">Logout</button>
</form>
</header>

<main>
<div class="cards">
<div class="card"><p>Total Devices</p><h2 id="deviceCount">0</h2></div>
<div class="card"><p>Total Device Messages</p><h2 id="messageCount">0</h2></div>
<div class="card"><p>Last Dashboard Update</p><h2 id="updated" style="font-size:17px">--</h2></div>
</div>

<section class="panel">
<h3>Admin Credentials</h3>
<p>Username: <b id="adminUsername">Loading...</b></p>
<p>Dashboard password: <span class="secret">Stored securely (not displayed)</span></p>
<p>Admin API key: <span class="secret">Stored securely (not displayed)</span></p>
<button onclick="changeUsername()">Change Username</button>
<button onclick="changePassword()">Change Password</button>
<button class="danger" onclick="rotateAdminKey()">Generate New Admin API Key</button>
<div id="adminResult"></div>
</section>

<section class="panel">
<h3>Registered Devices</h3>
<div class="tablewrap">
<table>
<thead><tr>
<th>Device ID</th><th>Data URL</th><th>Registered</th>
<th>Token Updated</th><th>Messages</th><th>Last Data</th><th>Credentials</th>
</tr></thead>
<tbody id="devices"><tr><td colspan="7">Loading...</td></tr></tbody>
</table>
</div>
</section>

<section class="panel">
<h3>All Device Data</h3>
<select id="filter" onchange="loadMessages()">
<option value="">All devices</option>
</select>
<button onclick="loadMessages()">Refresh Data</button>
<div class="tablewrap">
<table>
<thead><tr><th>ID</th><th>Device</th><th>Received</th><th>Data</th></tr></thead>
<tbody id="messages"><tr><td colspan="4">Loading...</td></tr></tbody>
</table>
</div>
</section>

<section class="panel">
<h3>General String Messages</h3>
<div class="tablewrap">
<table>
<thead><tr><th>ID</th><th>Received</th><th>Message</th></tr></thead>
<tbody id="general"><tr><td colspan="3">Loading...</td></tr></tbody>
</table>
</div>
</section>

<p id="status">Loading dashboard...</p>
</main>

<script>
async function api(url, options={}) {
    const response = await fetch(url, {
        credentials:"same-origin",
        ...options,
        headers: {
            "Content-Type":"application/json",
            ...(options.headers || {})
        }
    });
    if (response.status === 401) {
        if (url.startsWith("/api/")) {
            const data = await response.json();
            throw new Error(data.message || "Unauthorized");
        }
        location.href="/login";
        throw new Error("Login required");
    }
    const data=await response.json();
    if(!response.ok) throw new Error(data.message || "Request failed");
    return data;
}

function cell(value) {
    const td=document.createElement("td");
    td.textContent=value==null?"--":String(value);
    return td;
}

function emptyRow(body, columns, message) {
    const tr=document.createElement("tr");
    const td=cell(message);
    td.colSpan=columns;
    tr.appendChild(td);
    body.appendChild(tr);
}

async function loadAdmin() {
    const r=await api("/api/admin/credentials");
    document.getElementById("adminUsername").textContent=r.admin_username;
}

async function loadDevices() {
    const r=await api("/api/devices");
    document.getElementById("deviceCount").textContent=r.total_devices;

    const body=document.getElementById("devices");
    const filter=document.getElementById("filter");
    const old=filter.value;
    body.replaceChildren();
    filter.replaceChildren();

    const all=document.createElement("option");
    all.value="";
    all.textContent="All devices";
    filter.appendChild(all);

    let total=0;

    for(const d of r.devices) {
        total+=Number(d.total_messages);
        const tr=document.createElement("tr");
        tr.appendChild(cell(d.device_id));
        tr.appendChild(cell(d.data_url));
        tr.appendChild(cell(d.registered_at));
        tr.appendChild(cell(d.token_updated_at));
        tr.appendChild(cell(d.total_messages));
        tr.appendChild(cell(d.last_received_at));

        const td=document.createElement("td");
        const btn=document.createElement("button");
        btn.textContent="Regenerate Token";
        btn.className="danger";
        btn.onclick=()=>rotateDeviceToken(d.device_id);
        td.appendChild(btn);
        tr.appendChild(td);
        body.appendChild(tr);

        const op=document.createElement("option");
        op.value=d.device_id;
        op.textContent=d.device_id;
        filter.appendChild(op);
    }

    filter.value=old;
    if(!r.devices.length) emptyRow(body,7,"No devices registered.");
    document.getElementById("messageCount").textContent=total;
}

async function loadMessages() {
    const id=document.getElementById("filter").value;
    let url="/api/all-device-data?limit=1000";
    if(id) url+="&device_id="+encodeURIComponent(id);

    const r=await api(url);
    const body=document.getElementById("messages");
    body.replaceChildren();

    for(const m of r.messages) {
        const tr=document.createElement("tr");
        tr.appendChild(cell(m.id));
        tr.appendChild(cell(m.device_id));
        tr.appendChild(cell(m.received_at));
        const td=cell(m.message);
        const pre=document.createElement("pre");
        pre.textContent=m.message;
        td.replaceChildren(pre);
        tr.appendChild(td);
        body.appendChild(tr);
    }
    if(!r.messages.length) emptyRow(body,4,"No device data received.");
}

async function loadGeneral() {
    const r=await api("/api/general-messages");
    const body=document.getElementById("general");
    body.replaceChildren();
    for(const m of r.messages) {
        const tr=document.createElement("tr");
        tr.appendChild(cell(m.id));
        tr.appendChild(cell(m.received_at));
        tr.appendChild(cell(m.message));
        body.appendChild(tr);
    }
    if(!r.messages.length) emptyRow(body,3,"No general messages.");
}

async function refresh() {
    try {
        await loadAdmin();
        await loadDevices();
        await loadMessages();
        await loadGeneral();
        document.getElementById("updated").textContent=
            new Date().toLocaleTimeString();
        document.getElementById("status").textContent=
            "Connected. Refreshes every 10 seconds.";
    } catch(e) {
        document.getElementById("status").textContent="Error: "+e.message;
    }
}

async function rotateDeviceToken(id) {
    if(!confirm("Generate a new token for "+id+"? The old token will stop working.")) return;
    try {
        const r=await api("/api/device/"+encodeURIComponent(id)+"/rotate-token",
            {method:"POST",body:"{}"});
        showSecret("New device token for "+id, r.device_token);
        await refresh();
    } catch(e) { alert(e.message); }
}

async function rotateAdminKey() {
    if(!confirm("Generate a new Admin API key? The old key will stop working.")) return;
    try {
        const r=await api("/api/admin/rotate-api-key",
            {method:"POST",body:"{}"});
        showSecret("New Admin API key",r.admin_api_key);
    } catch(e) { alert(e.message); }
}

async function changeUsername() {
    const username=prompt("Enter new admin username:");
    if(!username) return;
    try {
        await api("/api/admin/change-username",{
            method:"POST",body:JSON.stringify({username})
        });
        alert("Username updated.");
        await loadAdmin();
    } catch(e) { alert(e.message); }
}

async function changePassword() {
    const current=prompt("Enter current admin password:");
    if(current===null) return;
    const next=prompt("Enter new password (at least 12 characters):");
    if(next===null) return;
    try {
        const r=await api("/api/admin/change-password",{
            method:"POST",
            body:JSON.stringify({current_password:current,new_password:next})
        });
        alert(r.message);
    } catch(e) { alert(e.message); }
}

function showSecret(title, secret) {
    const box=document.createElement("div");
    box.className="notice";
    const heading=document.createElement("h3");
    heading.textContent=title+" - copy and save now";
    const value=document.createElement("p");
    value.className="secret";
    value.textContent=secret;
    const copy=document.createElement("button");
    copy.textContent="Copy";
    copy.onclick=async()=>{
        await navigator.clipboard.writeText(secret);
        copy.textContent="Copied";
    };
    const close=document.createElement("button");
    close.className="gray";
    close.textContent="Close";
    close.onclick=()=>box.remove();
    box.append(heading,value,copy,close);
    document.getElementById("adminResult").replaceChildren(box);
}

refresh();
setInterval(refresh,10000);
</script>
</body>
</html>
"""


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
