
import os
import re
import json
import sqlite3
import secrets
import hashlib
import hmac
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, request, jsonify, session, redirect,
    url_for, render_template_string
)

app = Flask(__name__)

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

app.secret_key = os.environ.get("SECRET_KEY", "")

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY", "")

DB_PATH = os.environ.get("DB_PATH", "devices.db")

if not app.secret_key:
    raise RuntimeError("Set SECRET_KEY in Render environment variables.")

if not ADMIN_USERNAME or not ADMIN_PASSWORD or not ADMIN_API_KEY:
    raise RuntimeError(
        "Set ADMIN_USERNAME, ADMIN_PASSWORD and ADMIN_API_KEY "
        "in Render environment variables."
    )


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

def get_db():
    folder = os.path.dirname(DB_PATH)
    if folder:
        os.makedirs(folder, exist_ok=True)

    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                device_token_hash TEXT NOT NULL,
                registered_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS device_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                message TEXT NOT NULL,
                content_type TEXT,
                received_at TEXT NOT NULL,
                FOREIGN KEY(device_id)
                    REFERENCES devices(device_id)
                    ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_messages_device
            ON device_messages(device_id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_messages_received
            ON device_messages(received_at)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS general_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                content_type TEXT,
                received_at TEXT NOT NULL
            )
        """)


init_db()


# --------------------------------------------------
# COMMON FUNCTIONS
# --------------------------------------------------

def current_time():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def valid_device_id(device_id):
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", device_id))


def get_request_message():
    """
    Accepts either:
      JSON: {"message": "HELLO"}
      JSON: {"temperature": 25, "status": "ON"}
      Raw text: HELLO FROM DEVICE
    Stores the complete received body as text.
    """
    if request.is_json:
        data = request.get_json(silent=True)

        if data is None:
            return None

        if isinstance(data, dict) and "message" in data:
            value = data["message"]
            if isinstance(value, str):
                return value
            return json.dumps(value, ensure_ascii=False)

        return json.dumps(data, ensure_ascii=False)

    raw = request.get_data(as_text=True)
    if raw:
        return raw

    return None


def admin_api_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        supplied_key = request.headers.get("X-Admin-Key", "")

        if not supplied_key:
            supplied_key = request.args.get("admin_key", "")

        if not hmac.compare_digest(supplied_key, ADMIN_API_KEY):
            return jsonify({
                "status": False,
                "message": "Unauthorized. Invalid admin API key."
            }), 401

        return func(*args, **kwargs)

    return wrapper


def dashboard_login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            if request.path.startswith("/api/"):
                return jsonify({
                    "status": False,
                    "message": "Please log in to the dashboard."
                }), 401

            return redirect(url_for("login"))

        return func(*args, **kwargs)

    return wrapper


def device_token_required(func):
    @wraps(func)
    def wrapper(device_id, *args, **kwargs):
        supplied_token = request.headers.get("X-Device-Token", "")

        if not supplied_token and request.is_json:
            data = request.get_json(silent=True) or {}
            supplied_token = data.get("device_token", "")

        with get_db() as conn:
            device = conn.execute(
                "SELECT device_token_hash FROM devices WHERE device_id = ?",
                (device_id,)
            ).fetchone()

        if not device:
            return jsonify({
                "status": False,
                "message": "Device is not registered.",
                "device_id": device_id
            }), 404

        expected_hash = device["device_token_hash"]
        actual_hash = hash_token(supplied_token) if supplied_token else ""

        if not hmac.compare_digest(actual_hash, expected_hash):
            return jsonify({
                "status": False,
                "message": "Unauthorized. Invalid device token."
            }), 401

        return func(device_id, *args, **kwargs)

    return wrapper


# --------------------------------------------------
# HOME / HEALTH CHECK
# --------------------------------------------------

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": True,
        "message": "Device Management API is running.",
        "dashboard": "/dashboard",
        "api_endpoints": {
            "register_device": "POST /api/register-device",
            "list_devices": "GET /api/devices",
            "device_details": "GET /api/device/<device_id>",
            "device_data": "POST /<device_id>/data",
            "all_device_data": "GET /api/all-device-data",
            "general_string": "POST /api/post-string"
        }
    })


# --------------------------------------------------
# DEVICE REGISTRATION
# --------------------------------------------------

@app.route("/api/register-device", methods=["POST"])
@admin_api_required
def register_device():

    data = request.get_json(silent=True) or {}
    device_id = str(data.get("device_id", "")).strip()

    if not device_id:
        return jsonify({
            "status": False,
            "message": "device_id is required."
        }), 400

    if not valid_device_id(device_id):
        return jsonify({
            "status": False,
            "message": "Invalid device_id. Use letters, numbers, _ or -."
        }), 400

    token = secrets.token_urlsafe(32)
    token_hash = hash_token(token)

    try:
        with get_db() as conn:
            conn.execute("""
                INSERT INTO devices (
                    device_id,
                    device_token_hash,
                    registered_at
                )
                VALUES (?, ?, ?)
            """, (device_id, token_hash, current_time()))

    except sqlite3.IntegrityError:
        return jsonify({
            "status": False,
            "message": "Device ID already registered.",
            "device_id": device_id
        }), 409

    return jsonify({
        "status": True,
        "message": "Device registered successfully.",
        "device_id": device_id,
        "data_url": f"/{device_id}/data",
        "device_token": token,
        "note": "Save this device token securely. It is shown only once."
    }), 201


# --------------------------------------------------
# LIST ALL REGISTERED DEVICES
# --------------------------------------------------

@app.route("/api/devices", methods=["GET"])
@dashboard_login_required
def list_devices():

    with get_db() as conn:
        rows = conn.execute("""
            SELECT
                d.device_id,
                d.registered_at,
                COUNT(m.id) AS total_messages,
                MAX(m.received_at) AS last_received_at
            FROM devices d
            LEFT JOIN device_messages m
                ON d.device_id = m.device_id
            GROUP BY d.device_id
            ORDER BY d.registered_at DESC
        """).fetchall()

    devices = []

    for row in rows:
        devices.append({
            "device_id": row["device_id"],
            "registered_at": row["registered_at"],
            "data_url": f"/{row['device_id']}/data",
            "total_messages": row["total_messages"],
            "last_received_at": row["last_received_at"]
        })

    return jsonify({
        "status": True,
        "total_devices": len(devices),
        "devices": devices
    })


# --------------------------------------------------
# INDIVIDUAL DEVICE DETAILS
# --------------------------------------------------

@app.route("/api/device/<device_id>", methods=["GET"])
@dashboard_login_required
def get_device(device_id):

    with get_db() as conn:
        device = conn.execute("""
            SELECT device_id, registered_at
            FROM devices
            WHERE device_id = ?
        """, (device_id,)).fetchone()

        if not device:
            return jsonify({
                "status": False,
                "message": "Device not found."
            }), 404

        stats = conn.execute("""
            SELECT
                COUNT(*) AS total_messages,
                MAX(received_at) AS last_received_at
            FROM device_messages
            WHERE device_id = ?
        """, (device_id,)).fetchone()

    return jsonify({
        "status": True,
        "device": {
            "device_id": device["device_id"],
            "registered_at": device["registered_at"],
            "data_url": f"/{device_id}/data",
            "total_messages": stats["total_messages"],
            "last_received_at": stats["last_received_at"]
        }
    })


# --------------------------------------------------
# RECEIVE DATA FROM A REGISTERED DEVICE
# --------------------------------------------------

@app.route("/<device_id>/data", methods=["POST"])
@device_token_required
def receive_device_data(device_id):

    message = get_request_message()

    if message is None or message == "":
        return jsonify({
            "status": False,
            "message": "Request body is empty."
        }), 400

    received_at = current_time()

    with get_db() as conn:
        cursor = conn.execute("""
            INSERT INTO device_messages (
                device_id,
                message,
                content_type,
                received_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            device_id,
            message,
            request.content_type,
            received_at
        ))

        message_id = cursor.lastrowid

    return jsonify({
        "status": True,
        "message": "Device data received successfully.",
        "id": message_id,
        "device_id": device_id,
        "received_at": received_at
    }), 201


# --------------------------------------------------
# VIEW ALL DEVICE DATA
# --------------------------------------------------

@app.route("/api/all-device-data", methods=["GET"])
@dashboard_login_required
def all_device_data():

    device_id = request.args.get("device_id", "").strip()

    try:
        limit = int(request.args.get("limit", 1000))
    except ValueError:
        limit = 1000

    limit = max(1, min(limit, 5000))

    with get_db() as conn:
        if device_id:
            rows = conn.execute("""
                SELECT id, device_id, message,
                       content_type, received_at
                FROM device_messages
                WHERE device_id = ?
                ORDER BY id DESC
                LIMIT ?
            """, (device_id, limit)).fetchall()
        else:
            rows = conn.execute("""
                SELECT id, device_id, message,
                       content_type, received_at
                FROM device_messages
                ORDER BY id DESC
                LIMIT ?
            """, (limit,)).fetchall()

    messages = []

    for row in rows:
        messages.append({
            "id": row["id"],
            "device_id": row["device_id"],
            "message": row["message"],
            "content_type": row["content_type"],
            "received_at": row["received_at"]
        })

    return jsonify({
        "status": True,
        "total_returned": len(messages),
        "messages": messages
    })


# --------------------------------------------------
# EXISTING GENERAL STRING POST API
# --------------------------------------------------

@app.route("/api/post-string", methods=["POST"])
def post_string():

    message = get_request_message()

    if message is None or message == "":
        return jsonify({
            "status": False,
            "message": "Request body is empty."
        }), 400

    received_at = current_time()

    with get_db() as conn:
        cursor = conn.execute("""
            INSERT INTO general_messages (
                message,
                content_type,
                received_at
            )
            VALUES (?, ?, ?)
        """, (
            message,
            request.content_type,
            received_at
        ))

        message_id = cursor.lastrowid

    return jsonify({
        "status": True,
        "message": "String received successfully.",
        "id": message_id,
        "received_at": received_at
    }), 201


# --------------------------------------------------
# VIEW GENERAL STRING MESSAGES
# --------------------------------------------------

@app.route("/api/general-messages", methods=["GET"])
@dashboard_login_required
def general_messages():

    with get_db() as conn:
        rows = conn.execute("""
            SELECT id, message, content_type, received_at
            FROM general_messages
            ORDER BY id DESC
            LIMIT 1000
        """).fetchall()

    return jsonify({
        "status": True,
        "messages": [dict(row) for row in rows]
    })


# --------------------------------------------------
# ROTATE DEVICE TOKEN
# --------------------------------------------------

@app.route("/api/device/<device_id>/rotate-token", methods=["POST"])
@admin_api_required
def rotate_device_token(device_id):

    new_token = secrets.token_urlsafe(32)
    new_hash = hash_token(new_token)

    with get_db() as conn:
        cursor = conn.execute("""
            UPDATE devices
            SET device_token_hash = ?
            WHERE device_id = ?
        """, (new_hash, device_id))

        if cursor.rowcount == 0:
            return jsonify({
                "status": False,
                "message": "Device not found."
            }), 404

    return jsonify({
        "status": True,
        "message": "Device token changed successfully.",
        "device_id": device_id,
        "device_token": new_token,
        "note": "Update the device with this new token. The old token no longer works."
    })


# --------------------------------------------------
# DASHBOARD LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    error = ""

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        valid_username = hmac.compare_digest(
            username, ADMIN_USERNAME
        )
        valid_password = hmac.compare_digest(
            password, ADMIN_PASSWORD
        )

        if valid_username and valid_password:
            session.clear()
            session["admin_logged_in"] = True
            return redirect(url_for("dashboard"))

        error = "Invalid username or password."

    return render_template_string(LOGIN_HTML, error=error)


@app.route("/logout", methods=["POST"])
@dashboard_login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/dashboard", methods=["GET"])
@dashboard_login_required
def dashboard():
    return render_template_string(DASHBOARD_HTML)


# --------------------------------------------------
# DASHBOARD HTML
# --------------------------------------------------

LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Device API Login</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body {
            margin: 0;
            background: #f1f5f9;
            font-family: Arial, sans-serif;
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 100vh;
        }
        .box {
            background: white;
            width: 340px;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 5px 25px #0001;
        }
        input, button {
            box-sizing: border-box;
            width: 100%;
            padding: 12px;
            margin-top: 12px;
            border-radius: 6px;
        }
        input { border: 1px solid #cbd5e1; }
        button {
            border: 0;
            background: #2563eb;
            color: white;
            cursor: pointer;
        }
        .error { color: #dc2626; }
    </style>
</head>
<body>
    <form class="box" method="POST">
        <h2>Device Management</h2>
        <p>Admin Login</p>
        {% if error %}
            <p class="error">{{ error }}</p>
        {% endif %}
        <input name="username" placeholder="Username" required>
        <input name="password" type="password"
               placeholder="Password" required>
        <button type="submit">Login</button>
    </form>
</body>
</html>
"""


DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Device Management Dashboard</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">

    <style>
        * { box-sizing: border-box; }

        body {
            margin: 0;
            background: #f1f5f9;
            color: #0f172a;
            font-family: Arial, sans-serif;
        }

        header {
            background: #0f172a;
            color: white;
            padding: 18px 25px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            flex-wrap: wrap;
        }

        header h2 { margin: 0; }

        button {
            border: 0;
            border-radius: 6px;
            padding: 10px 15px;
            cursor: pointer;
        }

        .logout {
            background: #dc2626;
            color: white;
        }

        .refresh {
            background: #2563eb;
            color: white;
        }

        main {
            max-width: 1400px;
            margin: auto;
            padding: 20px;
        }

        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }

        .card {
            background: white;
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 2px 8px #0000000a;
        }

        .card p {
            color: #64748b;
            margin: 0 0 10px;
        }

        .card h2 {
            margin: 0;
            font-size: 28px;
        }

        .panel {
            background: white;
            padding: 18px;
            margin-bottom: 20px;
            border-radius: 10px;
            box-shadow: 0 2px 8px #0000000a;
        }

        .panel h3 { margin-top: 0; }

        .table-wrap { overflow-x: auto; }

        table {
            border-collapse: collapse;
            width: 100%;
            min-width: 700px;
        }

        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #e2e8f0;
            vertical-align: top;
        }

        th {
            background: #f8fafc;
            color: #475569;
        }

        .data-cell {
            max-width: 450px;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
        }

        select, input {
            padding: 10px;
            border: 1px solid #cbd5e1;
            border-radius: 6px;
            margin: 5px 5px 5px 0;
        }

        .muted { color: #64748b; }
        .status { margin-top: 10px; color: #64748b; }

        @media (max-width: 600px) {
            main { padding: 10px; }
            header { padding: 15px; }
        }
    </style>
</head>

<body>

<header>
    <h2>Device Management Dashboard</h2>
    <form method="POST" action="/logout">
        <button class="logout" type="submit">Logout</button>
    </form>
</header>

<main>

    <div class="cards">
        <div class="card">
            <p>Total Devices</p>
            <h2 id="totalDevices">0</h2>
        </div>

        <div class="card">
            <p>Total Device Messages</p>
            <h2 id="totalMessages">0</h2>
        </div>

        <div class="card">
            <p>Last Updated</p>
            <h2 id="lastUpdated" style="font-size:17px">--</h2>
        </div>
    </div>

    <section class="panel">
        <h3>Registered Devices</h3>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Device ID</th>
                        <th>Registration Date</th>
                        <th>Data URL</th>
                        <th>Total Messages</th>
                        <th>Last Received</th>
                    </tr>
                </thead>
                <tbody id="deviceTable">
                    <tr><td colspan="5">Loading...</td></tr>
                </tbody>
            </table>
        </div>
    </section>

    <section class="panel">
        <h3>All Device Data</h3>

        <label for="deviceFilter">Filter by device:</label>
        <select id="deviceFilter" onchange="loadMessages()">
            <option value="">All Devices</option>
        </select>

        <button class="refresh" onclick="refreshDashboard()">
            Refresh Now
        </button>

        <p class="muted">
            Showing the latest 1000 messages. Dashboard refreshes
            automatically every 10 seconds.
        </p>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Device ID</th>
                        <th>Received Date</th>
                        <th>Received Data</th>
                    </tr>
                </thead>
                <tbody id="messageTable">
                    <tr><td colspan="4">Loading...</td></tr>
                </tbody>
            </table>
        </div>
    </section>

    <section class="panel">
        <h3>General String Messages</h3>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Received Date</th>
                        <th>Message</th>
                    </tr>
                </thead>
                <tbody id="generalTable">
                    <tr><td colspan="3">Loading...</td></tr>
                </tbody>
            </table>
        </div>
    </section>

    <p class="status" id="status">Connecting...</p>

</main>

<script>
async function api(url) {
    const response = await fetch(url, {
        credentials: "same-origin"
    });

    if (response.status === 401) {
        window.location.href = "/login";
        throw new Error("Please log in again.");
    }

    if (!response.ok) {
        throw new Error("API request failed: " + response.status);
    }

    return await response.json();
}

function makeCell(value, className) {
    const td = document.createElement("td");
    td.textContent = value == null ? "--" : String(value);
    if (className) td.className = className;
    return td;
}

async function loadDevices() {
    const result = await api("/api/devices");
    const tbody = document.getElementById("deviceTable");
    const filter = document.getElementById("deviceFilter");

    tbody.replaceChildren();

    document.getElementById("totalDevices").textContent =
        result.total_devices;

    let total = 0;
    const selected = filter.value;

    filter.replaceChildren();

    const allOption = document.createElement("option");
    allOption.value = "";
    allOption.textContent = "All Devices";
    filter.appendChild(allOption);

    for (const device of result.devices) {
        total += Number(device.total_messages || 0);

        const row = document.createElement("tr");
        row.appendChild(makeCell(device.device_id));
        row.appendChild(makeCell(device.registered_at));
        row.appendChild(makeCell(device.data_url));
        row.appendChild(makeCell(device.total_messages));
        row.appendChild(makeCell(device.last_received_at));

        tbody.appendChild(row);

        const option = document.createElement("option");
        option.value = device.device_id;
        option.textContent = device.device_id;
        filter.appendChild(option);
    }

    filter.value = selected;

    if (result.devices.length === 0) {
        const row = document.createElement("tr");
        row.appendChild(makeCell("No devices registered."));
        row.firstChild.colSpan = 5;
        tbody.appendChild(row);
    }

    document.getElementById("totalMessages").textContent = total;
}

async function loadMessages() {
    const selected = document.getElementById("deviceFilter").value;
    let url = "/api/all-device-data?limit=1000";

    if (selected) {
        url += "&device_id=" + encodeURIComponent(selected);
    }

    const result = await api(url);
    const tbody = document.getElementById("messageTable");

    tbody.replaceChildren();

    for (const message of result.messages) {
        const row = document.createElement("tr");

        row.appendChild(makeCell(message.id));
        row.appendChild(makeCell(message.device_id));
        row.appendChild(makeCell(message.received_at));
        row.appendChild(makeCell(message.message, "data-cell"));

        tbody.appendChild(row);
    }

    if (result.messages.length === 0) {
        const row = document.createElement("tr");
        row.appendChild(makeCell("No device data received yet."));
        row.firstChild.colSpan = 4;
        tbody.appendChild(row);
    }
}

async function loadGeneralMessages() {
    const result = await api("/api/general-messages");
    const tbody = document.getElementById("generalTable");

    tbody.replaceChildren();

    for (const message of result.messages) {
        const row = document.createElement("tr");

        row.appendChild(makeCell(message.id));
        row.appendChild(makeCell(message.received_at));
        row.appendChild(makeCell(message.message, "data-cell"));

        tbody.appendChild(row);
    }

    if (result.messages.length === 0) {
        const row = document.createElement("tr");
        row.appendChild(makeCell("No general messages received."));
        row.firstChild.colSpan = 3;
        tbody.appendChild(row);
    }
}

async function refreshDashboard() {
    try {
        await loadDevices();
        await loadMessages();
        await loadGeneralMessages();

        const now = new Date();
        document.getElementById("lastUpdated").textContent =
            now.toLocaleTimeString();

        document.getElementById("status").textContent =
            "Dashboard connected. Auto-refresh enabled.";

    } catch (error) {
        document.getElementById("status").textContent =
            "Error: " + error.message;
    }
}

refreshDashboard();
setInterval(refreshDashboard, 10000);
</script>

</body>
</html>
"""


# --------------------------------------------------
# RUN SERVER LOCALLY
# Render uses Gunicorn, not this development server.
# --------------------------------------------------

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
