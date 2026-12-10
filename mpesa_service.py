import base64
import os
from datetime import datetime
from dotenv import load_dotenv
import requests

load_dotenv()

CONSUMER_KEY = os.getenv("MPESA_CONSUMER_KEY", "")
CONSUMER_SECRET = os.getenv("MPESA_CONSUMER_SECRET", "")
PASSKEY = os.getenv("MPESA_PASSKEY", "")
SHORTCODE = os.getenv("MPESA_SHORTCODE", "247247")
CALLBACK_URL = os.getenv("MPESA_CALLBACK_URL", "")


def normalize_kenya_phone(phone: str) -> str:
    p = "".join(ch for ch in phone if ch.isdigit())
    if p.startswith("0") and len(p) == 10:
        return "254" + p[1:]
    if p.startswith("7") or p.startswith("1"):
        return "254" + p
    return p


def get_daraja_token() -> str:
    if not CONSUMER_KEY or not CONSUMER_SECRET:
        raise ValueError("MPESA_CONSUMER_KEY and MPESA_CONSUMER_SECRET must be set in backend/.env")
    url = "https://api.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials"
    resp = requests.get(url, auth=(CONSUMER_KEY, CONSUMER_SECRET), timeout=15)
    resp.raise_for_status()
    return resp.json()["access_token"]


def initiate_stk_push(
    phone: str,
    amount: int,
    account_ref: str,
    tx_type: str = "CustomerPayBillOnline",
    party_b: str | None = None,
) -> dict:
    if not PASSKEY or not CALLBACK_URL:
        raise ValueError("MPESA_PASSKEY and MPESA_CALLBACK_URL must be set in backend/.env")
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    raw_pwd = f"{SHORTCODE}{PASSKEY}{timestamp}".encode()
    password = base64.b64encode(raw_pwd).decode()
    token = get_daraja_token()
    msisdn = normalize_kenya_phone(phone)
    payload = {
        "BusinessShortCode": SHORTCODE,
        "Password": password,
        "Timestamp": timestamp,
        "TransactionType": tx_type,
        "Amount": max(1, int(amount)),
        "PartyA": msisdn,
        "PartyB": party_b or SHORTCODE,
        "PhoneNumber": msisdn,
        "CallBackURL": CALLBACK_URL,
        "AccountReference": account_ref[:12],
        "TransactionDesc": "Jupiter Fast Foodz",
    }
    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.post(
        "https://api.safaricom.co.ke/mpesa/stkpush/v1/processrequest",
        json=payload,
        headers=headers,
        timeout=15,
    )
    return resp.json()
