
import os
import re
import json
import hmac
import base64
import hashlib
import secrets
import sqlite3

from datetime import datetime
from zoneinfo import ZoneInfo
from functools import wraps
from contextlib import closing

from flask import (
    Flask, request, jsonify, session, redirect,
    url_for, render_template_string
)
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken


app = Flask(__name__)

# ==================================================
# CONFIGURATION
# ==================================================

SECRET_KEY = os.environ.get("SECRET_KEY", "")
DB_PATH = os.environ.get("DB_PATH", "/tmp/devices.db")

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY is required in Render.")

app.secret_key = SECRET_KEY

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

# Derive encryption key from SECRET_KEY.
# IMPORTANT: Never change SECRET_KEY after deployment.
derived = hashlib.pbkdf2_hmac(
    "sha256",
    SECRET_KEY.encode(),
    b"device-api-credentials-v1",
    200000,
    dklen=32
)

FERNET_KEY = base64.urlsafe_b64encode(derived)
cipher = Fernet(FERNET_KEY)


# ==================================================
# DATABASE
# ==================================================

def get_db():
    folder = os.path.dirname(DB_PATH)

    if folder:
        os.makedirs(folder, exist_ok=True)

    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")

    return conn


def current_time():
    return datetime.now(
        ZoneInfo("Asia/Kolkata")
    ).isoformat(timespec="seconds")


def hash_value(value):
    return hashlib.sha256(value.encode()).hexdigest()


def encrypt_value(value):
    return cipher.encrypt(value.encode()).decode()


def decrypt_value(value):
    if not value:
        return None

    try:
        return cipher.decrypt(value.encode()).decode()
    except (InvalidToken, ValueError):
        return None


def get_setting(key):
    with closing(get_db()) as conn:
        row = conn.execute(
            "SELECT value FROM settings WHERE key=?",
            (key,)
        ).fetchone()

    return row["value"] if row else None


def set_setting(key, value):
    with closing(get_db()) as conn:
        with conn:
            conn.execute("""
                INSERT INTO settings(key, value)
                VALUES (?, ?)
                ON CONFLICT(key)
                DO UPDATE SET value=excluded.value
            """, (key, value))


def init_db():

    with closing(get_db()) as conn:
        with conn:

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

            columns = [
                row["name"]
                for row in conn.execute(
                    "PRAGMA table_info(devices)"
                ).fetchall()
            ]

            if "token_enc" not in columns:
                conn.execute(
                    "ALTER TABLE devices ADD COLUMN token_enc TEXT"
                )

            if "token_updated_at" not in columns:
                conn.execute("""
                    ALTER TABLE devices
                    ADD COLUMN token_updated_at TEXT
                """)

                conn.execute("""
                    UPDATE devices
                    SET token_updated_at=registered_at
                    WHERE token_updated_at IS NULL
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

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_device_received
                ON device_messages(received_at)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_general_received
                ON general_messages(received_at)
            """)

            username = conn.execute("""
                SELECT value FROM settings
                WHERE key='admin_username'
            """).fetchone()

            # First-time admin initialization.
            if not username:

                initial_username = os.environ.get(
                    "ADMIN_USERNAME", ""
                )

                initial_password = os.environ.get(
                    "ADMIN_PASSWORD", ""
                )

                initial_api_key = os.environ.get(
                    "ADMIN_API_KEY", ""
                )

                if not all([
                    initial_username,
                    initial_password,
                    initial_api_key
                ]):
                    raise RuntimeError(
                        "First database setup requires "
                        "ADMIN_USERNAME, ADMIN_PASSWORD "
                        "and ADMIN_API_KEY in Render."
                    )

                conn.execute(
                    "INSERT INTO settings VALUES (?,?)",
                    ("admin_username", initial_username)
                )

                conn.execute(
                    "INSERT INTO settings VALUES (?,?)",
                    (
                        "admin_password_hash",
                        generate_password_hash(initial_password)
                    )
                )

                conn.execute(
                    "INSERT INTO settings VALUES (?,?)",
                    (
                        "admin_api_key_hash",
                        hash_value(initial_api_key)
                    )
                )

                conn.execute(
                    "INSERT INTO settings VALUES (?,?)",
                    (
                        "admin_api_key_enc",
                        encrypt_value(initial_api_key)
                    )
                )

            # Migrate existing API key if possible.
            old_key = os.environ.get("ADMIN_API_KEY", "")
            old_hash = get_setting("admin_api_key_hash")
            old_enc = get_setting("admin_api_key_enc")

            if old_key and old_hash and not old_enc:

                if hmac.compare_digest(
                    hash_value(old_key),
                    old_hash
                ):
                    set_setting(
                        "admin_api_key_enc",
                        encrypt_value(old_key)
                    )


init_db()


# ==================================================
# AUTHENTICATION
# ==================================================

def admin_login_required(func):

    @wraps(func)
    def wrapper(*args, **kwargs):

        if not session.get("logged_in"):
            return jsonify({
                "status": False,
                "message": "Dashboard login required."
            }), 401

        return func(*args, **kwargs)

    return wrapper


def admin_key_required(func):

    @wraps(func)
    def wrapper(*args, **kwargs):

        supplied = request.headers.get("X-Admin-Key", "")
        expected = get_setting("admin_api_key_hash") or ""

        if not supplied or not hmac.compare_digest(
            hash_value(supplied),
            expected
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

        with closing(get_db()) as conn:
            device = conn.execute("""
                SELECT token_hash
                FROM devices
                WHERE device_id=?
            """, (device_id,)).fetchone()

        if not device:
            return jsonify({
                "status": False,
                "message": "Device is not registered."
            }), 404

        if not supplied or not hmac.compare_digest(
            hash_value(supplied),
            device["token_hash"]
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

            return (
                value
                if isinstance(value, str)
                else json.dumps(value, ensure_ascii=False)
            )

        return json.dumps(data, ensure_ascii=False)

    return request.get_data(as_text=True) or None


# ==================================================
# HOME
# ==================================================

@app.route("/")
def home():

    return jsonify({
        "status": True,
        "message": "Device Management API is running.",
        "dashboard": "/dashboard"
    })


# ==================================================
# LOGIN
# ==================================================

LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
<title>Device Management Login</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{
    font-family:Arial;
    background:#f1f5f9;
    display:grid;
    place-items:center;
    min-height:100vh;
    margin:0
}
.box{
    background:white;
    padding:30px;
    border-radius:12px;
    width:min(340px,85vw);
    box-shadow:0 4px 20px #0001
}
input,button{
    box-sizing:border-box;
    width:100%;
    padding:12px;
    margin-top:12px;
    border-radius:6px
}
input{border:1px solid #cbd5e1}
button{
    background:#2563eb;
    color:white;
    border:0;
    cursor:pointer
}
.error{color:#dc2626}
</style>
</head>
<body>
<form class="box" method="post">
<h2>Device Management</h2>
<p>Administrator Login</p>
{% if error %}<p class="error">{{error}}</p>{% endif %}
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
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
        stored_hash = get_setting("admin_password_hash")

        if (
            stored_username
            and stored_hash
            and hmac.compare_digest(username, stored_username)
            and check_password_hash(stored_hash, password)
        ):

            session.clear()
            session["logged_in"] = True

            return redirect(url_for("dashboard"))

        return render_template_string(
            LOGIN_HTML,
            error="Invalid username or password."
        )

    return render_template_string(LOGIN_HTML, error="")


@app.route("/logout", methods=["POST"])
@admin_login_required
def logout():

    session.clear()

    return redirect(url_for("login"))


# ==================================================
# DASHBOARD
# ==================================================

@app.route("/dashboard")
def dashboard():

    if not session.get("logged_in"):
        return redirect(url_for("login"))

    return render_template_string(DASHBOARD_HTML)


# ==================================================
# DEVICE REGISTRATION
# ==================================================

@app.route("/api/register-device", methods=["POST"])
@admin_key_required
def register_device():

    data = request.get_json(silent=True) or {}

    device_id = str(
        data.get("device_id", "")
    ).strip()

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", device_id):

        return jsonify({
            "status": False,
            "message": "Invalid device_id."
        }), 400

    token = secrets.token_urlsafe(32)
    timestamp = current_time()

    try:

        with closing(get_db()) as conn:
            with conn:

                conn.execute("""
                    INSERT INTO devices(
                        device_id,
                        token_hash,
                        registered_at,
                        token_updated_at,
                        token_enc
                    )
                    VALUES(?,?,?,?,?)
                """, (
                    device_id,
                    hash_value(token),
                    timestamp,
                    timestamp,
                    encrypt_value(token)
                ))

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
        "device_token": token
    }), 201


# ==================================================
# DEVICE LIST AND DETAILS
# ==================================================

@app.route("/api/devices")
@admin_login_required
def list_devices():

    with closing(get_db()) as conn:

        rows = conn.execute("""
            SELECT
                d.device_id,
                d.registered_at,
                d.token_updated_at,
                COUNT(m.id) AS total_messages,
                MAX(m.received_at) AS last_received_at
            FROM devices d
            LEFT JOIN device_messages m
                ON d.device_id=m.device_id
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


@app.route("/api/device/<device_id>")
@admin_login_required
def device_details(device_id):

    with closing(get_db()) as conn:

        row = conn.execute("""
            SELECT device_id, registered_at, token_updated_at
            FROM devices
            WHERE device_id=?
        """, (device_id,)).fetchone()

    if not row:

        return jsonify({
            "status": False,
            "message": "Device not found."
        }), 404

    return jsonify({
        "status": True,
        "device": dict(row),
        "data_url": f"/{device_id}/data"
    })


# ==================================================
# REVEAL DEVICE TOKEN
# ==================================================

@app.route(
    "/api/device/<device_id>/reveal-token",
    methods=["GET"]
)
@admin_login_required
def reveal_device_token(device_id):

    with closing(get_db()) as conn:

        row = conn.execute("""
            SELECT token_enc
            FROM devices
            WHERE device_id=?
        """, (device_id,)).fetchone()

    if not row:

        return jsonify({
            "status": False,
            "message": "Device not found."
        }), 404

    token = decrypt_value(row["token_enc"])

    if not token:

        return jsonify({
            "status": False,
            "message": "Token cannot be recovered. Regenerate this device token."
        }), 409

    response = jsonify({
        "status": True,
        "device_id": device_id,
        "device_token": token
    })

    response.headers["Cache-Control"] = "no-store"

    return response


# ==================================================
# REGENERATE DEVICE TOKEN
# ==================================================

@app.route(
    "/api/device/<device_id>/rotate-token",
    methods=["POST"]
)
@admin_login_required
def rotate_device_token(device_id):

    token = secrets.token_urlsafe(32)
    timestamp = current_time()

    with closing(get_db()) as conn:
        with conn:

            cursor = conn.execute("""
                UPDATE devices
                SET
                    token_hash=?,
                    token_enc=?,
                    token_updated_at=?
                WHERE device_id=?
            """, (
                hash_value(token),
                encrypt_value(token),
                timestamp,
                device_id
            ))

    if cursor.rowcount == 0:

        return jsonify({
            "status": False,
            "message": "Device not found."
        }), 404

    return jsonify({
        "status": True,
        "device_id": device_id,
        "device_token": token,
        "message": "New token generated."
    })


# ==================================================
# RECEIVE DEVICE DATA
# ==================================================

@app.route("/<device_id>/data", methods=["POST"])
@device_token_required
def receive_device_data(device_id):

    message = read_message()

    if message is None or message == "":

        return jsonify({
            "status": False,
            "message": "Empty request body."
        }), 400

    timestamp = current_time()

    with closing(get_db()) as conn:
        with conn:

            cursor = conn.execute("""
                INSERT INTO device_messages(
                    device_id,
                    message,
                    content_type,
                    received_at
                )
                VALUES(?,?,?,?)
            """, (
                device_id,
                message,
                request.content_type,
                timestamp
            ))

    return jsonify({
        "status": True,
        "message": "Device data received successfully.",
        "id": cursor.lastrowid,
        "device_id": device_id,
        "received_at": timestamp
    }), 201


# ==================================================
# ALL DEVICE DATA
# ==================================================

@app.route("/api/all-device-data")
@admin_login_required
def all_device_data():

    device_id = request.args.get(
        "device_id", ""
    ).strip()

    try:

        limit = max(
            1,
            min(int(request.args.get("limit", 1000)), 5000)
        )

    except ValueError:
        limit = 1000

    with closing(get_db()) as conn:

        if device_id:

            rows = conn.execute("""
                SELECT
                    id,
                    device_id,
                    message,
                    content_type,
                    received_at
                FROM device_messages
                WHERE device_id=?
                ORDER BY id DESC
                LIMIT ?
            """, (device_id, limit)).fetchall()

        else:

            rows = conn.execute("""
                SELECT
                    id,
                    device_id,
                    message,
                    content_type,
                    received_at
                FROM device_messages
                ORDER BY id DESC
                LIMIT ?
            """, (limit,)).fetchall()

    return jsonify({
        "status": True,
        "total_returned": len(rows),
        "messages": [dict(r) for r in rows]
    })


# ==================================================
# GENERAL STRING API
# ==================================================

@app.route("/api/post-string", methods=["POST"])
def post_string():

    message = read_message()

    if message is None or message == "":

        return jsonify({
            "status": False,
            "message": "Empty request body."
        }), 400

    timestamp = current_time()

    with closing(get_db()) as conn:
        with conn:

            cursor = conn.execute("""
                INSERT INTO general_messages(
                    message,
                    content_type,
                    received_at
                )
                VALUES(?,?,?)
            """, (
                message,
                request.content_type,
                timestamp
            ))

    return jsonify({
        "status": True,
        "message": "String received successfully.",
        "id": cursor.lastrowid,
        "received_at": timestamp
    }), 201


@app.route("/api/general-messages")
@admin_login_required
def general_messages():

    with closing(get_db()) as conn:

        rows = conn.execute("""
            SELECT id, message, content_type, received_at
            FROM general_messages
            ORDER BY id DESC
            LIMIT 1000
        """).fetchall()

    return jsonify({
        "status": True,
        "messages": [dict(r) for r in rows]
    })


# ==================================================
# DATA CLEANUP API
# ==================================================

@app.route("/api/admin/cleanup", methods=["POST"])
@admin_login_required
def cleanup_messages():

    data = request.get_json(silent=True) or {}

    action = str(
        data.get("action", "")
    ).strip()

    try:

        with closing(get_db()) as conn:

            with conn:

                # ----------------------------------
                # DELETE ALL DEVICE MESSAGES
                # ----------------------------------

                if action == "device_all":

                    cursor = conn.execute("""
                        DELETE FROM device_messages
                    """)

                    deleted = cursor.rowcount

                # ----------------------------------
                # DELETE ALL GENERAL MESSAGES
                # ----------------------------------

                elif action == "general_all":

                    cursor = conn.execute("""
                        DELETE FROM general_messages
                    """)

                    deleted = cursor.rowcount

                # ----------------------------------
                # DELETE MESSAGES OLDER THAN DAYS
                # ----------------------------------

                elif action == "older":

                    try:
                        days = int(data.get("days", 0))
                    except (ValueError, TypeError):
                        days = 0

                    if days not in (30, 60, 90, 180):

                        return jsonify({
                            "status": False,
                            "message": "Select 30, 60, 90 or 180 days."
                        }), 400

                    cutoff = (
                        datetime.now(timezone.utc)
                        - timedelta(days=days)
                    ).isoformat(timespec="seconds")

                    device_cursor = conn.execute("""
                        DELETE FROM device_messages
                        WHERE received_at < ?
                    """, (cutoff,))

                    general_cursor = conn.execute("""
                        DELETE FROM general_messages
                        WHERE received_at < ?
                    """, (cutoff,))

                    deleted = (
                        device_cursor.rowcount
                        + general_cursor.rowcount
                    )

                # ----------------------------------
                # DELETE ONE DEVICE'S MESSAGES
                # ----------------------------------

                elif action == "device_one":

                    device_id = str(
                        data.get("device_id", "")
                    ).strip()

                    if not device_id:

                        return jsonify({
                            "status": False,
                            "message": "Device ID is required."
                        }), 400

                    device = conn.execute("""
                        SELECT device_id
                        FROM devices
                        WHERE device_id=?
                    """, (device_id,)).fetchone()

                    if not device:

                        return jsonify({
                            "status": False,
                            "message": "Device not found."
                        }), 404

                    cursor = conn.execute("""
                        DELETE FROM device_messages
                        WHERE device_id=?
                    """, (device_id,))

                    deleted = cursor.rowcount

                else:

                    return jsonify({
                        "status": False,
                        "message": "Invalid cleanup action."
                    }), 400

        return jsonify({
            "status": True,
            "message": "Data cleanup completed successfully.",
            "action": action,
            "deleted_records": deleted
        })

    except Exception:

        app.logger.exception("Data cleanup failed")

        return jsonify({
            "status": False,
            "message": "Data cleanup failed. Check server logs."
        }), 500


# ==================================================
# ADMIN CREDENTIALS
# ==================================================

@app.route("/api/admin/credentials")
@admin_login_required
def admin_credentials():

    response = jsonify({
        "status": True,
        "admin_username": get_setting("admin_username"),
        "admin_api_key_available": bool(
            get_setting("admin_api_key_enc")
        )
    })

    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/api/admin/reveal-api-key")
@admin_login_required
def reveal_admin_api_key():

    encrypted = get_setting("admin_api_key_enc")
    key = decrypt_value(encrypted)

    if not key:

        return jsonify({
            "status": False,
            "message": "Existing key cannot be recovered. Generate a new key."
        }), 409

    response = jsonify({
        "status": True,
        "admin_api_key": key
    })

    response.headers["Cache-Control"] = "no-store"

    return response


@app.route(
    "/api/admin/rotate-api-key",
    methods=["POST"]
)
@admin_login_required
def rotate_admin_api_key():

    new_key = secrets.token_urlsafe(48)

    set_setting(
        "admin_api_key_hash",
        hash_value(new_key)
    )

    set_setting(
        "admin_api_key_enc",
        encrypt_value(new_key)
    )

    response = jsonify({
        "status": True,
        "message": "New Admin API key generated.",
        "admin_api_key": new_key
    })

    response.headers["Cache-Control"] = "no-store"

    return response


@app.route(
    "/api/admin/change-username",
    methods=["POST"]
)
@admin_login_required
def change_admin_username():

    data = request.get_json(silent=True) or {}

    username = str(
        data.get("username", "")
    ).strip()

    if not username or len(username) > 100:

        return jsonify({
            "status": False,
            "message": "Enter a valid username."
        }), 400

    set_setting("admin_username", username)

    return jsonify({
        "status": True,
        "message": "Username updated.",
        "admin_username": username
    })


@app.route(
    "/api/admin/change-password",
    methods=["POST"]
)
@admin_login_required
def change_admin_password():

    data = request.get_json(silent=True) or {}

    current = str(data.get("current_password", ""))
    new = str(data.get("new_password", ""))

    stored = get_setting("admin_password_hash")

    if not stored or not check_password_hash(stored, current):

        return jsonify({
            "status": False,
            "message": "Current password is incorrect."
        }), 401

    if len(new) < 12:

        return jsonify({
            "status": False,
            "message": "Password must contain at least 12 characters."
        }), 400

    set_setting(
        "admin_password_hash",
        generate_password_hash(new)
    )

    return jsonify({
        "status": True,
        "message": "Password updated successfully."
    })


# ==================================================
# DASHBOARD HTML
# ==================================================

DASHBOARD_HTML = r"""
<!DOCTYPE html>
<html>
<head>

<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">

<title>Device Management Dashboard</title>

<style>

*{box-sizing:border-box}

body{
    margin:0;
    background:#f1f5f9;
    color:#0f172a;
    font-family:Arial
}

header{
    background:#0f172a;
    color:white;
    padding:18px 24px;
    display:flex;
    justify-content:space-between;
    align-items:center
}

main{
    max-width:1500px;
    margin:auto;
    padding:20px
}

.panel,.card{
    background:white;
    border-radius:10px;
    padding:18px;
    margin-bottom:18px;
    box-shadow:0 2px 10px #0000000a
}

.cards{
    display:grid;
    grid-template-columns:repeat(auto-fit,minmax(170px,1fr));
    gap:14px
}

.card p{
    color:#64748b;
    margin:0 0 10px
}

.card h2{margin:0}

h3{margin-top:0}

input,select{
    padding:10px;
    border:1px solid #cbd5e1;
    border-radius:6px;
    margin:5px;
    max-width:100%
}

button{
    padding:9px 12px;
    border:0;
    border-radius:6px;
    cursor:pointer;
    background:#2563eb;
    color:white;
    margin:3px
}

button:hover{opacity:.9}

.danger{background:#dc2626}
.green{background:#15803d}
.gray{background:#475569}

.tablewrap{overflow-x:auto}

table{
    width:100%;
    border-collapse:collapse;
    min-width:750px
}

td,th{
    padding:11px;
    text-align:left;
    border-bottom:1px solid #e2e8f0;
    vertical-align:top
}

th{background:#f8fafc}

.secret{
    font-family:monospace;
    overflow-wrap:anywhere
}

.secretbox{
    display:flex;
    align-items:center;
    gap:5px;
    max-width:480px
}

.secretvalue{
    overflow-wrap:anywhere;
    word-break:break-all
}

.eye{
    background:#475569;
    min-width:38px;
    font-size:16px
}

.notice{
    padding:12px;
    background:#eff6ff;
    border-radius:7px;
    margin-top:12px
}

.muted{color:#64748b}

pre{
    white-space:pre-wrap;
    overflow-wrap:anywhere;
    margin:0;
    max-width:500px
}

.cleanup-result{
    padding:12px;
    margin-top:12px;
    border-radius:7px;
    background:#f1f5f9;
    overflow-wrap:anywhere
}

.cleanup-group{
    padding:14px 0;
    border-bottom:1px solid #e2e8f0
}

.cleanup-group:last-child{
    border-bottom:0
}

.cleanup-group h4{
    margin:5px 0 10px
}

@media(max-width:600px){
    main{padding:10px}
    header{padding:14px}
    header h2{font-size:18px}
}

</style>
</head>

<body>

<header>
    <h2>Device Management Dashboard</h2>

    <form method="post" action="/logout">
        <button class="danger">Logout</button>
    </form>
</header>

<main>

<!-- DASHBOARD SUMMARY -->

<div class="cards">

    <div class="card">
        <p>Total Devices</p>
        <h2 id="deviceCount">0</h2>
    </div>

    <div class="card">
        <p>Total Device Messages</p>
        <h2 id="messageCount">0</h2>
    </div>

    <div class="card">
        <p>Last Updated</p>
        <h2 id="updated" style="font-size:17px">--</h2>
    </div>

</div>


<!-- ADMIN CREDENTIALS -->

<section class="panel">

    <h3>Admin Credentials</h3>

    <p>Admin Username</p>

    <div class="secretbox">

        <span id="adminUsername" class="secretvalue">
            Loading...
        </span>

        <button class="eye" onclick="changeUsername()">
            Edit
        </button>

    </div>

    <p>Admin API Key</p>

    <div class="secretbox">

        <span id="adminKey" class="secretvalue">
            ••••••••••••••••
        </span>

        <button
            class="eye"
            id="adminEye"
            onclick="toggleAdminKey()"
        >👁</button>

    </div>

    <button
        class="danger"
        onclick="rotateAdminKey()"
    >
        Generate New Admin API Key
    </button>

    <button onclick="changePassword()">
        Change Admin Password
    </button>

    <div id="adminResult"></div>

</section>


<!-- REGISTERED DEVICES -->

<section class="panel">

    <h3>Registered Devices and Credentials</h3>

    <div class="tablewrap">

        <table>

            <thead>
                <tr>
                    <th>Device ID</th>
                    <th>Data URL</th>
                    <th>Device Token</th>
                    <th>Registered</th>
                    <th>Token Updated</th>
                    <th>Messages</th>
                    <th>Last Received</th>
                    <th>Action</th>
                </tr>
            </thead>

            <tbody id="devices">
                <tr><td colspan="8">Loading...</td></tr>
            </tbody>

        </table>

    </div>

</section>


<!-- DEVICE DATA -->

<section class="panel">

    <h3>All Device Data</h3>

    <select id="filter" onchange="loadMessages()">
        <option value="">All Devices</option>
    </select>

    <button onclick="loadMessages()">Refresh</button>

    <div class="tablewrap">

        <table>

            <thead>
                <tr>
                    <th>ID</th>
                    <th>Device</th>
                    <th>Received</th>
                    <th>Data</th>
                </tr>
            </thead>

            <tbody id="messages"></tbody>

        </table>

    </div>

</section>


<!-- GENERAL STRING MESSAGES -->

<section class="panel">

    <h3>General String Messages</h3>

    <div class="tablewrap">

        <table>

            <thead>
                <tr>
                    <th>ID</th>
                    <th>Received</th>
                    <th>Message</th>
                </tr>
            </thead>

            <tbody id="general"></tbody>

        </table>

    </div>

</section>


<!-- DATA CLEANUP -->

<section class="panel">

    <h3>Data Cleanup Management</h3>

    <p class="muted">
        Remove old stored messages to free up database space.
        Registered devices and credentials will not be deleted.
    </p>


    <div class="cleanup-group">

        <h4>1. Delete old messages</h4>

        <p class="muted">
            Deletes device messages and general string messages
            older than the selected period.
        </p>

        <select id="cleanupDays">

            <option value="30">Older than 30 days</option>
            <option value="60">Older than 60 days</option>
            <option value="90">Older than 90 days</option>
            <option value="180">Older than 180 days</option>

        </select>

        <button
            class="danger"
            onclick="runCleanup('older')"
        >
            Delete Old Messages
        </button>

    </div>


    <div class="cleanup-group">

        <h4>2. Delete messages for one device</h4>

        <p class="muted">
            Deletes only the selected device's received messages.
        </p>

        <select id="cleanupDevice">

            <option value="">Select Device</option>

        </select>

        <button
            class="danger"
            onclick="runCleanup('device_one')"
        >
            Delete Selected Device Data
        </button>

    </div>


    <div class="cleanup-group">

        <h4>3. Delete all device messages</h4>

        <p class="muted">
            Deletes all received data from all registered devices.
            Device registrations and tokens remain.
        </p>

        <button
            class="danger"
            onclick="runCleanup('device_all')"
        >
            Delete All Device Messages
        </button>

    </div>


    <div class="cleanup-group">

        <h4>4. Delete all general string messages</h4>

        <p class="muted">
            Deletes every message received through
            /api/post-string.
        </p>

        <button
            class="danger"
            onclick="runCleanup('general_all')"
        >
            Delete All General Messages
        </button>

    </div>


    <div
        id="cleanupResult"
        class="cleanup-result"
        aria-live="polite"
    >
        No cleanup operation performed.
    </div>

</section>


<p class="muted" id="status">Connecting...</p>

</main>


<script>

const visibleDevices = new Set();

let adminVisible = false;


// ==================================================
// API HELPER
// ==================================================

async function api(url, options={}) {

    const response = await fetch(url, {

        credentials:"same-origin",
        cache:"no-store",

        ...options,

        headers:{
            "Content-Type":"application/json",
            ...(options.headers||{})
        }

    });

    const data = await response.json();

    if(response.status === 401) {

        if(url.startsWith("/api/")) {
            throw new Error(data.message || "Unauthorized");
        }

        location.href="/login";

        throw new Error("Login required");
    }

    if(!response.ok) {
        throw new Error(data.message || "Request failed");
    }

    return data;
}


// ==================================================
// TABLE HELPERS
// ==================================================

function cell(value) {

    const td = document.createElement("td");

    td.textContent = value == null
        ? "--"
        : String(value);

    return td;
}


function emptyRow(body, count, message) {

    const tr = document.createElement("tr");

    const td = cell(message);

    td.colSpan = count;

    tr.appendChild(td);

    body.appendChild(tr);
}


// ==================================================
// ADMIN DETAILS
// ==================================================

async function loadAdmin() {

    const r = await api("/api/admin/credentials");

    document.getElementById(
        "adminUsername"
    ).textContent = r.admin_username;

}


async function toggleAdminKey() {

    const box = document.getElementById("adminKey");

    const button = document.getElementById("adminEye");

    if(adminVisible) {

        box.textContent = "••••••••••••••••";

        button.textContent = "👁";

        adminVisible = false;

        return;
    }

    try {

        const r = await api("/api/admin/reveal-api-key");

        box.textContent = r.admin_api_key;

        button.textContent = "🙈";

        adminVisible = true;

    } catch(e) {

        alert(e.message);

    }

}


// ==================================================
// LOAD REGISTERED DEVICES
// ==================================================

async function loadDevices() {

    const r = await api("/api/devices");

    document.getElementById(
        "deviceCount"
    ).textContent = r.total_devices;


    const body = document.getElementById("devices");

    const filter = document.getElementById("filter");

    const cleanupDevice = document.getElementById(
        "cleanupDevice"
    );

    const old = filter.value;

    const oldCleanupDevice = cleanupDevice.value;

    body.replaceChildren();

    filter.replaceChildren();

    cleanupDevice.replaceChildren();


    const all = document.createElement("option");

    all.value = "";

    all.textContent = "All Devices";

    filter.appendChild(all);


    const defaultCleanup = document.createElement("option");

    defaultCleanup.value = "";

    defaultCleanup.textContent = "Select Device";

    cleanupDevice.appendChild(defaultCleanup);


    let total = 0;


    for(const d of r.devices) {

        total += Number(d.total_messages || 0);


        const tr = document.createElement("tr");

        tr.appendChild(cell(d.device_id));

        tr.appendChild(cell(d.data_url));


        // DEVICE TOKEN

        const tokenCell = document.createElement("td");

        const tokenBox = document.createElement("div");

        tokenBox.className = "secretbox";

        const tokenText = document.createElement("span");

        tokenText.className = "secretvalue";

        tokenText.textContent = visibleDevices.has(d.device_id)
            ? "Loading..."
            : "••••••••••••••";


        const eye = document.createElement("button");

        eye.className = "eye";

        eye.textContent = visibleDevices.has(d.device_id)
            ? "🙈"
            : "👁";

        eye.title = "Show or hide device token";

        eye.onclick = () => toggleDeviceToken(
            d.device_id,
            tokenText,
            eye
        );


        tokenBox.append(tokenText, eye);

        tokenCell.appendChild(tokenBox);

        tr.appendChild(tokenCell);


        tr.appendChild(cell(d.registered_at));

        tr.appendChild(cell(d.token_updated_at));

        tr.appendChild(cell(d.total_messages));

        tr.appendChild(cell(d.last_received_at));


        // REGENERATE TOKEN BUTTON

        const action = cell("");

        const rotate = document.createElement("button");

        rotate.className = "danger";

        rotate.textContent = "Regenerate";

        rotate.onclick = () => rotateDeviceToken(d.device_id);

        action.appendChild(rotate);

        tr.appendChild(action);

        body.appendChild(tr);


        if(visibleDevices.has(d.device_id)) {

            revealDeviceToken(
                d.device_id,
                tokenText
            );

        }


        // DEVICE FILTER OPTION

        const op = document.createElement("option");

        op.value = d.device_id;

        op.textContent = d.device_id;

        filter.appendChild(op);


        // CLEANUP DEVICE OPTION

        const cleanupOption = document.createElement("option");

        cleanupOption.value = d.device_id;

        cleanupOption.textContent = d.device_id;

        cleanupDevice.appendChild(cleanupOption);

    }


    filter.value = old;

    cleanupDevice.value = oldCleanupDevice;


    if(!r.devices.length) {

        emptyRow(body, 8, "No devices registered.");

    }


    document.getElementById(
        "messageCount"
    ).textContent = total;

}


// ==================================================
// REVEAL DEVICE TOKEN
// ==================================================

async function revealDeviceToken(id, element) {

    try {

        const r = await api(
            "/api/device/" +
            encodeURIComponent(id) +
            "/reveal-token"
        );

        if(visibleDevices.has(id)) {

            element.textContent = r.device_token;

        }

    } catch(e) {

        element.textContent = "Not available - regenerate token";

        visibleDevices.delete(id);

    }

}


// ==================================================
// TOGGLE DEVICE TOKEN
// ==================================================

async function toggleDeviceToken(id, element, button) {

    if(visibleDevices.has(id)) {

        visibleDevices.delete(id);

        element.textContent = "••••••••••••••";

        button.textContent = "👁";

        return;

    }

    visibleDevices.add(id);

    element.textContent = "Loading...";

    button.textContent = "🙈";

    await revealDeviceToken(id, element);

}


// ==================================================
// REGENERATE DEVICE TOKEN
// ==================================================

async function rotateDeviceToken(id) {

    if(!confirm(
        "Regenerate token for " + id +
        "? The old token will stop working."
    )) return;


    try {

        const r = await api(
            "/api/device/" +
            encodeURIComponent(id) +
            "/rotate-token",
            {
                method:"POST",
                body:"{}"
            }
        );


        visibleDevices.add(id);

        await loadDevices();


        alert(
            "New token for " + id + ":\n\n" +
            r.device_token +
            "\n\nCopy and update the device now."
        );

    } catch(e) {

        alert(e.message);

    }

}


// ==================================================
// REGENERATE ADMIN API KEY
// ==================================================

async function rotateAdminKey() {

    if(!confirm(
        "Generate a new Admin API key? " +
        "The old key will stop working."
    )) return;


    try {

        const r = await api(
            "/api/admin/rotate-api-key",
            {
                method:"POST",
                body:"{}"
            }
        );


        document.getElementById(
            "adminKey"
        ).textContent = r.admin_api_key;


        document.getElementById(
            "adminEye"
        ).textContent = "🙈";


        adminVisible = true;


        alert(
            "New Admin API key:\n\n" +
            r.admin_api_key +
            "\n\nCopy and save it securely."
        );

    } catch(e) {

        alert(e.message);

    }

}


// ==================================================
// CHANGE ADMIN USERNAME
// ==================================================

async function changeUsername() {

    const username = prompt(
        "Enter new admin username:"
    );

    if(!username) return;


    try {

        await api(
            "/api/admin/change-username",
            {
                method:"POST",
                body:JSON.stringify({username})
            }
        );


        await loadAdmin();

        alert("Admin username updated.");

    } catch(e) {

        alert(e.message);

    }

}


// ==================================================
// CHANGE ADMIN PASSWORD
// ==================================================

async function changePassword() {

    const current = prompt(
        "Enter current admin password:"
    );

    if(current === null) return;


    const next = prompt(
        "Enter new password (minimum 12 characters):"
    );

    if(next === null) return;


    try {

        const r = await api(
            "/api/admin/change-password",
            {
                method:"POST",
                body:JSON.stringify({
                    current_password:current,
                    new_password:next
                })
            }
        );


        alert(r.message);

    } catch(e) {

        alert(e.message);

    }

}


// ==================================================
// LOAD DEVICE MESSAGES
// ==================================================

async function loadMessages() {

    const id = document.getElementById("filter").value;

    let url = "/api/all-device-data?limit=1000";

    if(id) {

        url += "&device_id=" + encodeURIComponent(id);

    }


    const r = await api(url);

    const body = document.getElementById("messages");

    body.replaceChildren();


    for(const m of r.messages) {

        const tr = document.createElement("tr");

        tr.appendChild(cell(m.id));

        tr.appendChild(cell(m.device_id));

        tr.appendChild(cell(m.received_at));


        const td = cell("");

        const pre = document.createElement("pre");

        pre.textContent = m.message;

        td.appendChild(pre);

        tr.appendChild(td);

        body.appendChild(tr);

    }


    if(!r.messages.length) {

        emptyRow(
            body,
            4,
            "No device data received."
        );

    }

}


// ==================================================
// LOAD GENERAL MESSAGES
// ==================================================

async function loadGeneral() {

    const r = await api("/api/general-messages");

    const body = document.getElementById("general");

    body.replaceChildren();


    for(const m of r.messages) {

        const tr = document.createElement("tr");

        tr.appendChild(cell(m.id));

        tr.appendChild(cell(m.received_at));

        tr.appendChild(cell(m.message));

        body.appendChild(tr);

    }


    if(!r.messages.length) {

        emptyRow(
            body,
            3,
            "No general messages."
        );

    }

}


// ==================================================
// DATA CLEANUP
// ==================================================

async function runCleanup(action) {

    let payload = {
        action: action
    };

    let confirmation = "";


    // DELETE OLD MESSAGES

    if(action === "older") {

        const days = document.getElementById(
            "cleanupDays"
        ).value;

        payload.days = Number(days);

        confirmation =
            "Delete all device and general messages " +
            "older than " + days + " days?";

    }


    // DELETE ONE DEVICE

    else if(action === "device_one") {

        const deviceId = document.getElementById(
            "cleanupDevice"
        ).value;

        if(!deviceId) {

            alert("Please select a device.");

            return;

        }

        payload.device_id = deviceId;

        confirmation =
            "Delete all stored messages for device " +
            deviceId + "?";

    }


    // DELETE ALL DEVICE MESSAGES

    else if(action === "device_all") {

        confirmation =
            "Delete ALL device messages? " +
            "Registered devices and tokens will remain.";

    }


    // DELETE ALL GENERAL MESSAGES

    else if(action === "general_all") {

        confirmation =
            "Delete ALL general string messages?";

    }


    // CONFIRMATION

    if(!confirm(
        confirmation +
        "\n\nThis action cannot be undone."
    )) {

        return;

    }


    const resultBox = document.getElementById(
        "cleanupResult"
    );

    resultBox.textContent = "Deleting data...";


    try {

        const result = await api(
            "/api/admin/cleanup",
            {
                method:"POST",
                body:JSON.stringify(payload)
            }
        );


        resultBox.textContent =
            "SUCCESS: " +
            result.deleted_records +
            " records deleted successfully.";


        // Refresh dashboard data.

        await loadDevices();

        await loadMessages();

        await loadGeneral();


    } catch(e) {

        resultBox.textContent =
            "CLEANUP ERROR: " + e.message;

    }

}


// ==================================================
// DASHBOARD REFRESH
// ==================================================

async function refreshDashboard() {

    try {

        await loadAdmin();

        await loadDevices();

        await loadMessages();

        await loadGeneral();


        document.getElementById(
            "updated"
        ).textContent = new Date().toLocaleTimeString();


        document.getElementById(
            "status"
        ).textContent =
            "Connected. Automatic refresh every 10 seconds.";


    } catch(e) {

        document.getElementById(
            "status"
        ).textContent =
            "Dashboard error: " + e.message;

    }

}


refreshDashboard();

setInterval(refreshDashboard, 10000);

</script>

</body>
</html>
"""


# ==================================================
# LOCAL DEVELOPMENT
# ==================================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
