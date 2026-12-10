import sqlite3
from pathlib import Path

DB_DIR = Path(__file__).parent / "data"
DB_DIR.mkdir(exist_ok=True)

OWNER_DB = DB_DIR / "owner_master.db"
CEO_DB = DB_DIR / "ceo_operations.db"

def get_owner_conn():
    conn = sqlite3.connect(OWNER_DB)
    conn.row_factory = sqlite3.Row
    return conn

def get_ceo_conn():
    conn = sqlite3.connect(CEO_DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_databases():
    oc = get_owner_conn()
    oc.executescript("""
    CREATE TABLE IF NOT EXISTS owner_account (
        id TEXT PRIMARY KEY, name TEXT, username TEXT UNIQUE, password_hash TEXT, id_number TEXT, phone TEXT
    );
    CREATE TABLE IF NOT EXISTS deduction_rules (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        food_packaging_pct REAL DEFAULT 40.00,
        overhead_pct REAL DEFAULT 34.39,
        salaries_pct REAL DEFAULT 10.00
    );
    CREATE TABLE IF NOT EXISTS branches (
        id TEXT PRIMARY KEY, name TEXT, till TEXT, paybill TEXT, manager_id TEXT
    );
    CREATE TABLE IF NOT EXISTS receipts (
        id TEXT PRIMARY KEY, timestamp TEXT, branch_id TEXT, branch_name TEXT,
        manager_name TEXT, method TEXT, ref TEXT, checkout_request_id TEXT,
        payment_status TEXT DEFAULT 'CONFIRMED', phone TEXT, items_json TEXT, total REAL
    );
    CREATE TABLE IF NOT EXISTS mpesa_callbacks (
        checkout_request_id TEXT PRIMARY KEY,
        merchant_request_id TEXT,
        result_code INTEGER,
        result_desc TEXT,
        mpesa_receipt_number TEXT,
        amount REAL,
        phone_number TEXT,
        raw_json TEXT,
        received_at TEXT
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, actor TEXT, action TEXT
    );
    """)
    oc.execute("INSERT OR IGNORE INTO deduction_rules (id, food_packaging_pct, overhead_pct, salaries_pct) VALUES (1, 40.00, 34.39, 10.00)")
    for bid, bname in [("nairobi", "Nairobi"), ("nakuru", "Nakuru"), ("mombasa", "Mombasa"), ("kisumu", "Kisumu")]:
        oc.execute("INSERT OR IGNORE INTO branches (id, name, till, paybill, manager_id) VALUES (?, ?, '', '', NULL)", (bid, bname))
    oc.commit()
    oc.close()

    cc = get_ceo_conn()
    cc.executescript("""
    CREATE TABLE IF NOT EXISTS ceo_account (
        id TEXT PRIMARY KEY, name TEXT, username TEXT UNIQUE, password_hash TEXT, id_number TEXT, phone TEXT, service_no TEXT
    );
    CREATE TABLE IF NOT EXISTS employees (
        id TEXT PRIMARY KEY, service_no TEXT UNIQUE, name TEXT, id_number TEXT, phone TEXT,
        branch_id TEXT, username TEXT UNIQUE, password_hash TEXT, role TEXT, status TEXT
    );
    CREATE TABLE IF NOT EXISTS branch_finished_stock (
        branch_id TEXT, item_id TEXT, name TEXT, price REAL, qty INTEGER,
        PRIMARY KEY (branch_id, item_id)
    );
    CREATE TABLE IF NOT EXISTS branch_ingredients (
        branch_id TEXT, name TEXT, qty REAL,
        PRIMARY KEY (branch_id, name)
    );
    CREATE TABLE IF NOT EXISTS otp_codes (
        username TEXT PRIMARY KEY, code TEXT, expires_at TEXT
    );
    CREATE TABLE IF NOT EXISTS sms_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, recipient TEXT, message TEXT, status TEXT
    );
    """)
    cc.commit()
    cc.close()
