import os
import sqlite3
from datetime import datetime
from pathlib import Path
import requests

try:
    from database import get_ceo_conn
except ModuleNotFoundError:
    def get_ceo_conn():
        db_path = Path(__file__).parent / "data" / "ceo_operations.db"
        db_path.parent.mkdir(exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE TABLE IF NOT EXISTS sms_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, recipient TEXT, message TEXT, status TEXT)"
        )
        return conn

AT_API_KEY = os.getenv("AFRICASTALKING_API_KEY", "")
AT_USERNAME = os.getenv("AFRICASTALKING_USERNAME", "jupiterfastfoodz")
AT_SENDER_ID = os.getenv("AFRICASTALKING_SENDER_ID", "")

def dispatch_sms(phone: str, message: str) -> dict:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    status = "queued_no_api_key"
    provider_resp = None

    if AT_API_KEY:
        payload = {"username": AT_USERNAME, "to": phone, "message": message}
        if AT_SENDER_ID:
            payload["from"] = AT_SENDER_ID
        resp = requests.post(
            "https://api.africastalking.com/version1/messaging",
            headers={"apiKey": AT_API_KEY, "Accept": "application/json"},
            data=payload,
            timeout=15,
        )
        resp.raise_for_status()
        provider_resp = resp.json()
        status = "sent"

    conn = get_ceo_conn()
    conn.execute(
        "INSERT INTO sms_logs (timestamp, recipient, message, status) VALUES (?, ?, ?, ?)",
        (ts, phone, message, status),
    )
    conn.commit()
    conn.close()
    return {"status": status, "recipient": phone, "provider_response": provider_resp}
