
from flask import Flask, request, jsonify
from datetime import datetime, timezone

app = Flask(__name__)

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": True,
        "message": "String API is running"
    }), 200


@app.route("/api/post-string", methods=["POST"])
def post_string():

    try:
        data = request.get_json(silent=True)

        if not data or "message" not in data:
            return jsonify({
                "status": False,
                "message": "Missing message field"
            }), 400

        received_string = data["message"]

        if not isinstance(received_string, str):
            return jsonify({
                "status": False,
                "message": "Message must be a string"
            }), 400

        print("Received String:", received_string)

        return jsonify({
            "status": True,
            "message": "Data received successfully",
            "received_data": received_string,
            "received_at": datetime.now(timezone.utc).isoformat()
        }), 200

    except Exception as e:
        return jsonify({
            "status": False,
            "error": str(e)
        }), 500


if __name__ == "__main__":
    import os
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000))
    )
