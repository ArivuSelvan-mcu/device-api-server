import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from threading import Lock

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

API_TOKEN = os.environ.get("API_TOKEN", "")
DB_PATH = os.environ.get("DB_PATH", "tracker.db")
NOMINATIM_URL = os.environ.get(
    "NOMINATIM_URL", "https://nominatim.openstreetmap.org/reverse"
)
GEOCODER_USER_AGENT = os.environ.get(
    "GEOCODER_USER_AGENT", "A7672S-GPSTracker/1.0 (configure-contact-email)"
)
db_lock = Lock()
_geocode_last_request = 0.0


def db():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    folder = os.path.dirname(DB_PATH)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with db_lock:
        conn = db()
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS live_points (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    company_id INTEGER NOT NULL,
                    device_id TEXT NOT NULL,
                    gps_time TEXT NOT NULL,
                    latitude REAL NOT NULL,
                    longitude REAL NOT NULL,
                    speed_kmph REAL NOT NULL DEFAULT 0,
                    altitude REAL,
                    course REAL,
                    raw_message TEXT,
                    received_at TEXT NOT NULL,
                    UNIQUE(device_id, gps_time)
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_live_device_time
                ON live_points(device_id, gps_time)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS trips (
                    trip_id TEXT PRIMARY KEY,
                    company_id INTEGER NOT NULL,
                    device_id TEXT NOT NULL,
                    trip_date TEXT,
                    start_json TEXT NOT NULL,
                    stop_json TEXT NOT NULL,
                    trip_km REAL NOT NULL,
                    tracked_odometer_km REAL NOT NULL,
                    duration_s INTEGER NOT NULL,
                    trip_hours REAL NOT NULL,
                    total_trip_hours REAL NOT NULL,
                    max_speed_kmh REAL NOT NULL,
                    gps_gap INTEGER NOT NULL DEFAULT 0,
                    message_json TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
            """)
            conn.commit()
        finally:
            conn.close()


def authorized():
    supplied = request.args.get("token") or request.headers.get("X-API-Token")
    return bool(API_TOKEN) and supplied == API_TOKEN


def parse_message(payload):
    message = payload.get("message", {})
    if isinstance(message, str):
        try:
            return json.loads(message)
        except (ValueError, TypeError):
            return {"raw_message": message}
    if isinstance(message, dict):
        return message
    return {}
