from flask import Flask, request, jsonify
from flask_cors import CORS
import sqlite3
from datetime import datetime
import os

# ---------------- CONFIG ----------------
DB_PATH = os.environ.get("HONEYPOT_DB", "attacks.db")

app = Flask(__name__)
CORS(app)  # allow frontend access

# ---------------- DATABASE ----------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS attacks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            attack_type TEXT,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()

def add_attack(ip, attack_type):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("INSERT INTO attacks (ip, attack_type, timestamp) VALUES (?, ?, ?)",
              (ip, attack_type, timestamp))
    conn.commit()
    conn.close()

def get_metrics():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT COUNT(*), MAX(timestamp) FROM attacks")
    total, last = c.fetchone()
    conn.close()
    return total or 0, last or "No attacks yet"

# ---------------- ROUTES ----------------
@app.route("/api/log", methods=["POST"])
def log_attack():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid JSON"}), 400

    ip = data.get("ip")
    attack_type = data.get("attack_type")

    if not ip or not attack_type:
        return jsonify({"error": "Missing ip or attack_type"}), 400

    add_attack(ip, attack_type)
    return jsonify({"status": "Attack logged successfully"}), 201


@app.route("/api/metrics", methods=["GET"])
def metrics():
    total, last = get_metrics()
    return jsonify({
        "totalAttacks": total,
        "lastAttack": last
    })


# ---------------- MAIN ----------------
if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
