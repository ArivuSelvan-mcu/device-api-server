
from flask import Flask, request, jsonify
import os
import hmac
from datetime import datetime, timezone

app = Flask(__name__)

# Set API_TOKEN in Render environment variables
API_TOKEN = os.environ.get("API_TOKEN", "")


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": "online",
        "message": "Public Device API Server"
    })


@app.route("/status", methods=["GET"])
def status():
    return jsonify({
        "status": "online",
        "server": "Device API"
    })


@app.route("/api/device/data", methods=["GET", "POST"])
def receive_data():

    # GET: Browser URL
    if request.method == "GET":
        data = request.args.to_dict()
        token = data.pop("token", "")

    # POST: JSON / Postman / MicroPython
    else:
        data = request.get_json(silent=True) or {}
        token = request.headers.get("X-API-Token", "")

        if not token:
            token = data.pop("token", "")

    # Authentication
    if not API_TOKEN or not hmac.compare_digest(
        str(token), API_TOKEN
    ):
        return jsonify({
            "status": "error",
            "message": "Invalid API token"
        }), 401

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
        data["company_id"] = int(company_id)
    except (ValueError, TypeError):
        return jsonify({
            "status": "error",
            "message": "company_id must be numeric"
        }), 400

    print("DATA RECEIVED:", data)

    return jsonify({
        "device_id": device_id,
        "message": "Data received",
        "status": "success",
        "received_at": datetime.now(timezone.utc).isoformat()
    }), 200


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000))
    )
