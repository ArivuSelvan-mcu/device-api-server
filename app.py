
from flask import Flask, request, jsonify
import os
import hmac
import json
import psycopg2
from psycopg2.extras import RealDictCursor
from datetime import datetime, timezone

app = Flask(__name__)

API_TOKEN = os.environ.get("API_TOKEN", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "")


# ============================================================
# DATABASE CONNECTION
# ============================================================

def get_db():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")

    return psycopg2.connect(
        DATABASE_URL,
        sslmode="require",
        connect_timeout=10
    )


# ============================================================
# CREATE GPS TABLE AUTOMATICALLY
# ============================================================

def create_gps_table():

    conn = get_db()

    try:
        cur = conn.cursor()

        cur.execute("""
            CREATE TABLE IF NOT EXISTS gps_records (
                id BIGSERIAL PRIMARY KEY,
                device_id VARCHAR(100) NOT NULL,
                company_id INTEGER NOT NULL,
                latitude DOUBLE PRECISION NOT NULL,
                longitude DOUBLE PRECISION NOT NULL,
                altitude DOUBLE PRECISION,
                speed DOUBLE PRECISION,
                satellites INTEGER,
                gps_fix BOOLEAN DEFAULT TRUE,
                received_at TIMESTAMPTZ DEFAULT NOW(),
                raw_data JSONB
            )
        """)

        conn.commit()
        cur.close()

    finally:
        conn.close()


# ============================================================
# API TOKEN AUTHENTICATION
# ============================================================

def authenticate():

    token = request.headers.get("X-API-Token", "")

    if not token:
        token = request.args.get("token", "")

    if not token and request.is_json:
        data = request.get_json(silent=True) or {}
        token = data.get("token", "")

    if not API_TOKEN or not hmac.compare_digest(
        str(token), API_TOKEN
    ):
        return False

    return True


# ============================================================
# HOME
# ============================================================

@app.route("/", methods=["GET"])
def home():

    return jsonify({
        "status": "online",
        "message": "Public Device API Server"
    })


# ============================================================
# STATUS
# ============================================================

@app.route("/status", methods=["GET"])
def status():

    return jsonify({
        "status": "online",
        "server": "Device API"
    })


# ============================================================
# SAVE GPS DATA
# ============================================================

def save_gps(data, device_id, company_id):

    if "latitude" not in data or "longitude" not in data:
        return False

    latitude = float(data["latitude"])
    longitude = float(data["longitude"])

    if not (-90 <= latitude <= 90):
        raise ValueError("Invalid latitude")

    if not (-180 <= longitude <= 180):
        raise ValueError("Invalid longitude")

    altitude = data.get("altitude")
    speed = data.get("speed")
    satellites = data.get("satellites")
    gps_fix = data.get("gps_fix", True)

    conn = get_db()

    try:
        cur = conn.cursor()

        cur.execute("""
            INSERT INTO gps_records (
                device_id,
                company_id,
                latitude,
                longitude,
                altitude,
                speed,
                satellites,
                gps_fix,
                raw_data
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id, received_at
        """, (
            str(device_id),
            int(company_id),
            latitude,
            longitude,
            float(altitude) if altitude is not None else None,
            float(speed) if speed is not None else None,
            int(satellites) if satellites is not None else None,
            bool(gps_fix),
            json.dumps(data)
        ))

        record = cur.fetchone()

        conn.commit()

        cur.close()

        return {
            "id": record[0],
            "received_at": record[1].isoformat()
        }

    finally:
        conn.close()


# ============================================================
# RECEIVE DEVICE DATA
# ============================================================

@app.route("/api/device/data", methods=["GET", "POST"])
def receive_data():

    if request.method == "GET":
        data = request.args.to_dict()
    else:
        data = request.get_json(silent=True) or {}

    if not authenticate():
        return jsonify({
            "status": "error",
            "message": "Invalid API token"
        }), 401

    data.pop("token", None)

    device_id = data.get("device_id")
    company_id = data.get("company_id")

    if not device_id:
        return jsonify({
            "status": "error",
            "message": "device_id is required"
        }), 400

    if not company_id:
        return jsonify({
            "status": "error",
            "message": "Valid company_id is required"
        }), 400

    try:
        company_id = int(company_id)

        if company_id <= 0:
            raise ValueError()

    except (ValueError, TypeError):
        return jsonify({
            "status": "error",
            "message": "company_id must be numeric and positive"
        }), 400

    print("DATA RECEIVED:", data)

    gps_record = None

    try:
        # Save only when both GPS coordinates are supplied
        if "latitude" in data and "longitude" in data:

            create_gps_table()

            gps_record = save_gps(
                data,
                device_id,
                company_id
            )

    except (ValueError, TypeError) as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 400

    except Exception as e:
        app.logger.exception("GPS database save failed")

        return jsonify({
            "status": "error",
            "message": "Database save failed",
            "detail": str(e)
        }), 500

    return jsonify({
        "status": "success",
        "message": "Data received",
        "device_id": device_id,
        "gps_saved": gps_record is not None,
        "gps_record": gps_record,
        "received_at": datetime.now(timezone.utc).isoformat()
    }), 200


# ============================================================
# GET GPS RECORDS
# ============================================================

@app.route("/api/gps/records", methods=["GET"])
def get_gps_records():

    if not authenticate():
        return jsonify({
            "status": "error",
            "message": "Invalid API token"
        }), 401

    try:
        create_gps_table()

        limit = min(
            max(int(request.args.get("limit", 100)), 1),
            500
        )

        device_id = request.args.get("device_id")
        company_id = request.args.get("company_id")

        query = """
            SELECT
                id,
                device_id,
                company_id,
                latitude,
                longitude,
                altitude,
                speed,
                satellites,
                gps_fix,
                received_at
            FROM gps_records
        """

        conditions = []
        params = []

        if device_id:
            conditions.append("device_id = %s")
            params.append(device_id)

        if company_id:
            conditions.append("company_id = %s")
            params.append(int(company_id))

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY received_at DESC LIMIT %s"
        params.append(limit)

        conn = get_db()

        try:
            cur = conn.cursor(cursor_factory=RealDictCursor)
            cur.execute(query, params)

            records = cur.fetchall()

            result = []

            for row in records:
                item = dict(row)
                item["received_at"] = item["received_at"].isoformat()
                result.append(item)

            cur.close()

        finally:
            conn.close()

        return jsonify({
            "status": "success",
            "total_records": len(result),
            "records": result
        }), 200

    except Exception as e:
        app.logger.exception("GPS records retrieval failed")

        return jsonify({
            "status": "error",
            "message": "Could not retrieve GPS records",
            "detail": str(e)
        }), 500


# ============================================================
# RUN SERVER
# ============================================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000))
    )
