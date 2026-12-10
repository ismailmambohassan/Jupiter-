import base64
import hashlib
import hmac
import json
import os
import random
import time
from datetime import datetime, timedelta
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from database import init_databases, get_owner_conn, get_ceo_conn
from mpesa_service import initiate_stk_push, normalize_kenya_phone
from sms_service import dispatch_sms

load_dotenv()
init_databases()

app = FastAPI(title="Jupiter Fast Foodz Production API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

AUTH_SECRET = os.getenv("APP_AUTH_SECRET", "change-this-secret-in-env").encode("utf-8")

MENU_CATALOG = [
    {"id": "tea", "name": "Tea", "price": 50, "recipe": {"Tea Leaves (g)": 10, "Milk (ml)": 150, "Sugar (g)": 15, "Cup/Lid": 1}},
    {"id": "mandazi", "name": "Mandazi", "price": 25, "recipe": {"Wheat Flour (g)": 80, "Cooking Oil (ml)": 20, "Sugar (g)": 15}},
    {"id": "samosa", "name": "Samosa", "price": 50, "recipe": {"Wheat Flour (g)": 50, "Beef/Filling (g)": 60, "Cooking Oil (ml)": 20}},
    {"id": "boiled_egg", "name": "Boiled egg", "price": 35, "recipe": {"Eggs (pcs)": 1}},
    {"id": "chapati", "name": "Chapati", "price": 40, "recipe": {"Wheat Flour (g)": 120, "Cooking Oil (ml)": 25}},
    {"id": "chapati_beans", "name": "Chapati and beans", "price": 120, "recipe": {"Wheat Flour (g)": 120, "Cooking Oil (ml)": 30, "Beans (g)": 150, "Takeaway Box": 1}},
    {"id": "chapati_ndengu", "name": "Chapati and ndengu", "price": 130, "recipe": {"Wheat Flour (g)": 120, "Cooking Oil (ml)": 30, "Ndengu (g)": 150, "Takeaway Box": 1}},
    {"id": "rice_beans", "name": "Rice and beans", "price": 130, "recipe": {"Rice (g)": 180, "Beans (g)": 150, "Cooking Oil (ml)": 20, "Takeaway Box": 1}},
    {"id": "rice_ndengu", "name": "Rice and ndengu", "price": 140, "recipe": {"Rice (g)": 180, "Ndengu (g)": 150, "Cooking Oil (ml)": 20, "Takeaway Box": 1}},
    {"id": "ugali_sukuma", "name": "Ugali and sukuma", "price": 100, "recipe": {"Maize Meal (g)": 200, "Sukuma Wiki (g)": 150, "Cooking Oil (ml)": 20, "Takeaway Box": 1}},
    {"id": "ugali_beef", "name": "Ugali and beef", "price": 180, "recipe": {"Maize Meal (g)": 200, "Beef Stew (g)": 180, "Cooking Oil (ml)": 25, "Takeaway Box": 1}},
    {"id": "rice_beef", "name": "Rice and beef", "price": 200, "recipe": {"Rice (g)": 180, "Beef Stew (g)": 180, "Cooking Oil (ml)": 25, "Takeaway Box": 1}},
    {"id": "bottled_water", "name": "Bottled water", "price": 50, "recipe": {"Water Bottle 500ml": 1}},
    {"id": "juice", "name": "Juice", "price": 80, "recipe": {"Fresh Juice (ml)": 300, "Cup/Lid": 1}},
]

DEFAULT_INGREDIENTS = [
    "Wheat Flour (g)", "Cooking Oil (ml)", "Sugar (g)", "Tea Leaves (g)",
    "Milk (ml)", "Eggs (pcs)", "Beef/Filling (g)", "Beans (g)",
    "Ndengu (g)", "Rice (g)", "Maize Meal (g)", "Sukuma Wiki (g)",
    "Beef Stew (g)", "Water Bottle 500ml", "Fresh Juice (ml)",
    "Takeaway Box", "Cup/Lid",
]


def seed_branch_stock(branch_id: str):
    cc = get_ceo_conn()
    for m in MENU_CATALOG:
        cc.execute(
            "INSERT OR IGNORE INTO branch_finished_stock (branch_id, item_id, name, price, qty) VALUES (?, ?, ?, ?, 0)",
            (branch_id, m["id"], m["name"], m["price"]),
        )
    for ing in DEFAULT_INGREDIENTS:
        cc.execute(
            "INSERT OR IGNORE INTO branch_ingredients (branch_id, name, qty) VALUES (?, ?, 0)",
            (branch_id, ing),
        )
    cc.commit()
    cc.close()


def add_audit_log(actor: str, action: str):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    oc = get_owner_conn()
    oc.execute("INSERT INTO audit_logs (timestamp, actor, action) VALUES (?, ?, ?)", (ts, actor, action))
    oc.commit()
    oc.close()


def hash_pw(pw: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}:{dk.hex()}"


def verify_pw(pw: str, stored: str) -> bool:
    if not stored:
        return False
    if ":" not in stored:
        return hmac.compare_digest(hashlib.sha256(pw.encode("utf-8")).hexdigest(), stored)
    salt_hex, dk_hex = stored.split(":", 1)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt_hex), 120_000)
    return hmac.compare_digest(dk.hex(), dk_hex)


def create_token(user: dict) -> str:
    payload = {
        "id": user["id"],
        "name": user["name"],
        "role": user["role"],
        "username": user["username"],
        "branch_id": user.get("branch_id"),
        "exp": int(time.time()) + 86400 * 7,
    }
    b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = hmac.new(AUTH_SECRET, b64.encode(), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def decode_token(authorization: str | None = Header(default=None)) -> dict | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    if "." not in token:
        return None
    b64, sig = token.split(".", 1)
    expected = hmac.new(AUTH_SECRET, b64.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    pad = "=" * (-len(b64) % 4)
    data = json.loads(base64.urlsafe_b64decode(b64 + pad).decode())
    if data.get("exp", 0) < time.time():
        return None
    return data


def require_roles(allowed: list[str]):
    def checker(user: dict | None = Depends(decode_token)):
        if not user or user.get("role") not in allowed:
            raise HTTPException(403, f"Permission denied. Required role: {', '.join(allowed)}")
        return user
    return checker


class SetupAccountReq(BaseModel):
    role: str
    name: str
    username: str
    password: str
    id_number: str
    phone: str


class LoginReq(BaseModel):
    username: str
    password: str


class OtpRequest(BaseModel):
    username: str
    id_number: str
    phone: str


class OtpResetReq(BaseModel):
    username: str
    otp: str
    new_password: str


class SaleRequest(BaseModel):
    branch_id: str
    branch_name: str
    manager_name: str
    method: str
    phone: str
    till_or_paybill: str | None = None
    items: list
    total: float


class StockUpdateReq(BaseModel):
    branch_id: str
    item_type: str
    item_key: str
    qty_delta: float


class PriceUpdateReq(BaseModel):
    branch_id: str
    item_id: str
    new_price: float
    apply_all: bool = True


class CatalogItemReq(BaseModel):
    branch_id: str
    item_type: str
    name: str
    unit_or_price: str = ""
    qty: float = 0


class CatalogDeleteReq(BaseModel):
    branch_id: str
    item_type: str
    item_key: str


class BranchCreateReq(BaseModel):
    name: str
    till: str = ""
    paybill: str = ""


class BranchUpdateReq(BaseModel):
    till: str = ""
    paybill: str = ""


class EmployeeCreate(BaseModel):
    name: str
    id_number: str
    phone: str
    branch_id: str


class ManagerAssignReq(BaseModel):
    username: str
    password: str


class DeductionUpdate(BaseModel):
    food_packaging_pct: float
    overhead_pct: float
    salaries_pct: float


@app.get("/api/health")
def health():
    return {"status": "ok", "databases": ["owner_master.db", "ceo_operations.db"]}


@app.get("/api/auth/status")
def auth_status():
    oc = get_owner_conn()
    has_owner = oc.execute("SELECT COUNT(*) as c FROM owner_account").fetchone()["c"] > 0
    oc.close()
    return {"has_owner": has_owner}


@app.post("/api/auth/setup")
def setup_executive(req: SetupAccountReq):
    role = req.role.upper()
    pw_hash = hash_pw(req.password)
    if role == "OWNER":
        oc = get_owner_conn()
        oc.execute(
            "INSERT OR REPLACE INTO owner_account (id, name, username, password_hash, id_number, phone) VALUES ('owner_1', ?, ?, ?, ?, ?)",
            (req.name, req.username, pw_hash, req.id_number, req.phone),
        )
        oc.commit()
        oc.close()
        add_audit_log(req.name, f"Configured OWNER account: {req.name}")
        user = {"id": "owner_1", "name": req.name, "role": "OWNER", "username": req.username}
        return {"status": "owner_configured", "token": create_token(user), "user": user}
    elif role == "CEO":
        cc = get_ceo_conn()
        cc.execute(
            "INSERT OR REPLACE INTO ceo_account (id, name, username, password_hash, id_number, phone, service_no) VALUES ('ceo_1', ?, ?, ?, ?, ?, 'JFF-CEO-001')",
            (req.name, req.username, pw_hash, req.id_number, req.phone),
        )
        cc.commit()
        cc.close()
        add_audit_log(req.name, f"Configured CEO account: {req.name}")
        user = {"id": "ceo_1", "name": req.name, "role": "CEO", "username": req.username}
        return {"status": "ceo_configured", "token": create_token(user), "user": user}
    raise HTTPException(400, "Role must be OWNER or CEO")


@app.post("/api/auth/login")
def login(req: LoginReq):
    oc = get_owner_conn()
    owner = oc.execute("SELECT * FROM owner_account WHERE username = ?", (req.username,)).fetchone()
    oc.close()
    if owner and verify_pw(req.password, owner["password_hash"]):
        user = {"id": owner["id"], "name": owner["name"], "role": "OWNER", "username": owner["username"]}
        return {**user, "token": create_token(user)}

    cc = get_ceo_conn()
    ceo = cc.execute("SELECT * FROM ceo_account WHERE username = ?", (req.username,)).fetchone()
    if ceo and verify_pw(req.password, ceo["password_hash"]):
        cc.close()
        user = {"id": ceo["id"], "name": ceo["name"], "role": "CEO", "username": ceo["username"]}
        return {**user, "token": create_token(user)}

    emp = cc.execute(
        "SELECT * FROM employees WHERE username = ? AND status = 'ACTIVE' AND role = 'MANAGER'",
        (req.username,),
    ).fetchone()
    cc.close()
    if emp and verify_pw(req.password, emp["password_hash"]):
        user = {"id": emp["id"], "name": emp["name"], "role": "MANAGER", "username": emp["username"], "branch_id": emp["branch_id"]}
        return {**user, "token": create_token(user)}
    raise HTTPException(403, "Access denied: Only Owner, CEO, and Branch Managers can log in.")


@app.post("/api/auth/otp-request")
def request_otp(req: OtpRequest):
    cc = get_ceo_conn()
    oc = get_owner_conn()
    acc = oc.execute("SELECT username, id_number, phone FROM owner_account WHERE username = ?", (req.username,)).fetchone()
    if not acc:
        acc = cc.execute("SELECT username, id_number, phone FROM ceo_account WHERE username = ?", (req.username,)).fetchone()
    if not acc:
        acc = cc.execute(
            "SELECT username, id_number, phone FROM employees WHERE username = ? AND status = 'ACTIVE' AND role = 'MANAGER'",
            (req.username,),
        ).fetchone()
    oc.close()
    if not acc or acc["id_number"] != req.id_number or acc["phone"] != req.phone:
        cc.close()
        raise HTTPException(404, "Username, ID Number, and Phone Number do not match")

    code = str(random.randint(100000, 999999))
    exp = (datetime.now() + timedelta(minutes=10)).isoformat()
    cc.execute("INSERT OR REPLACE INTO otp_codes (username, code, expires_at) VALUES (?, ?, ?)", (req.username, code, exp))
    cc.commit()
    cc.close()
    dispatch_sms(req.phone, f"Jupiter Fast Foodz Password Reset OTP: {code}. Valid for 10 minutes.")
    return {"status": "otp_sent"}


@app.post("/api/auth/otp-reset")
def reset_password(req: OtpResetReq):
    cc = get_ceo_conn()
    row = cc.execute("SELECT * FROM otp_codes WHERE username = ? AND code = ?", (req.username, req.otp)).fetchone()
    if not row or datetime.fromisoformat(row["expires_at"]) < datetime.now():
        cc.close()
        raise HTTPException(400, "Invalid or expired OTP")
    new_hash = hash_pw(req.new_password)
    cc.execute("DELETE FROM otp_codes WHERE username = ?", (req.username,))
    cc.execute("UPDATE ceo_account SET password_hash = ? WHERE username = ?", (new_hash, req.username))
    cc.execute("UPDATE employees SET password_hash = ? WHERE username = ? AND role = 'MANAGER'", (new_hash, req.username))
    cc.commit()
    cc.close()
    oc = get_owner_conn()
    oc.execute("UPDATE owner_account SET password_hash = ? WHERE username = ?", (new_hash, req.username))
    oc.commit()
    oc.close()
    add_audit_log("SYSTEM", f"Password reset via OTP for {req.username}")
    return {"status": "password_updated"}


@app.get("/api/sync/state")
def get_full_state(user: dict = Depends(require_roles(["OWNER", "CEO", "MANAGER"]))):
    oc = get_owner_conn()
    branch_rows = [dict(r) for r in oc.execute("SELECT * FROM branches").fetchall()]
    ded_row = oc.execute("SELECT * FROM deduction_rules WHERE id = 1").fetchone()
    rec_rows = [dict(r) for r in oc.execute("SELECT * FROM receipts ORDER BY timestamp DESC LIMIT 200").fetchall()]
    audit_rows = [dict(r) for r in oc.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200").fetchall()]
    has_owner = oc.execute("SELECT COUNT(*) as c FROM owner_account").fetchone()["c"] > 0
    oc.close()

    cc = get_ceo_conn()
    emp_rows = [dict(r) for r in cc.execute("SELECT id, service_no, name, id_number, phone, branch_id, username, role, status FROM employees").fetchall()]
    sms_rows = [dict(r) for r in cc.execute("SELECT * FROM sms_logs ORDER BY id DESC LIMIT 200").fetchall()]
    cc.close()

    branches_out = []
    for b in branch_rows:
        bid = b["id"]
        cc = get_ceo_conn()
        fin_rows = cc.execute("SELECT * FROM branch_finished_stock WHERE branch_id = ?", (bid,)).fetchall()
        ing_rows = cc.execute("SELECT * FROM branch_ingredients WHERE branch_id = ?", (bid,)).fetchall()
        cc.close()
        if not fin_rows and not ing_rows:
            seed_branch_stock(bid)
            cc = get_ceo_conn()
            fin_rows = cc.execute("SELECT * FROM branch_finished_stock WHERE branch_id = ?", (bid,)).fetchall()
            ing_rows = cc.execute("SELECT * FROM branch_ingredients WHERE branch_id = ?", (bid,)).fetchall()
            cc.close()
        finished = {r["item_id"]: {"name": r["name"], "price": r["price"], "qty": r["qty"]} for r in fin_rows}
        ingredients = {r["name"]: r["qty"] for r in ing_rows}
        branches_out.append({
            "id": bid,
            "name": b["name"],
            "till": b["till"] or "",
            "paybill": b["paybill"] or "",
            "managerId": b["manager_id"],
            "stock": {"finished": finished, "ingredients": ingredients},
        })

    employees_out = [{
        "id": e["id"],
        "serviceNo": e["service_no"],
        "name": e["name"],
        "idNumber": e["id_number"],
        "phone": e["phone"],
        "branchId": e["branch_id"],
        "username": e["username"],
        "role": e["role"],
        "status": e["status"],
    } for e in emp_rows]

    receipts_out = [{
        "id": r["id"],
        "timestamp": r["timestamp"],
        "branchId": r["branch_id"],
        "branchName": r["branch_name"],
        "managerName": r["manager_name"],
        "method": r["method"],
        "ref": r["ref"],
        "phone": r["phone"] or "-",
        "items": json.loads(r["items_json"] or "[]"),
        "total": r["total"],
    } for r in rec_rows]

    return {
        "hasOwner": has_owner,
        "deductions": {
            "foodPackaging": ded_row["food_packaging_pct"] if ded_row else 40.0,
            "overhead": ded_row["overhead_pct"] if ded_row else 34.39,
            "salaries": ded_row["salaries_pct"] if ded_row else 10.0,
        },
        "branches": branches_out,
        "employees": employees_out,
        "receipts": receipts_out,
        "smsLogs": [{"time": s["timestamp"], "to": s["recipient"], "message": s["message"]} for s in sms_rows],
        "auditLogs": [{"time": a["timestamp"], "actor": a["actor"], "action": a["action"]} for a in audit_rows],
    }


@app.get("/api/branches")
def list_branches():
    oc = get_owner_conn()
    rows = [dict(r) for r in oc.execute("SELECT * FROM branches").fetchall()]
    oc.close()
    return {"branches": rows}


@app.post("/api/branches")
def create_branch(req: BranchCreateReq, user: dict = Depends(require_roles(["OWNER", "CEO"]))):
    bid = "".join(c if c.isalnum() else "_" for c in req.name.lower().strip())
    oc = get_owner_conn()
    oc.execute("INSERT OR REPLACE INTO branches (id, name, till, paybill, manager_id) VALUES (?, ?, ?, ?, NULL)", (bid, req.name.strip(), req.till.strip(), req.paybill.strip()))
    oc.commit()
    oc.close()
    seed_branch_stock(bid)
    add_audit_log(user["name"], f"Added new branch: {req.name.strip()}")
    return {"id": bid, "name": req.name.strip()}


@app.put("/api/branches/{branch_id}")
def update_branch_till(branch_id: str, req: BranchUpdateReq, user: dict = Depends(require_roles(["OWNER", "CEO"]))):
    oc = get_owner_conn()
    oc.execute("UPDATE branches SET till = ?, paybill = ? WHERE id = ?", (req.till.strip(), req.paybill.strip(), branch_id))
    oc.commit()
    oc.close()
    add_audit_log(user["name"], f"Updated {branch_id} Till ({req.till or 'Cleared'}) & Paybill ({req.paybill or 'Cleared'})")
    return {"status": "updated"}


@app.delete("/api/branches/{branch_id}")
def delete_branch(branch_id: str, user: dict = Depends(require_roles(["OWNER", "CEO"]))):
    oc = get_owner_conn()
    count = oc.execute("SELECT COUNT(*) as c FROM branches").fetchone()["c"]
    if count <= 1:
        oc.close()
        raise HTTPException(400, "At least one branch must remain")
    oc.execute("DELETE FROM branches WHERE id = ?", (branch_id,))
    oc.commit()
    oc.close()
    cc = get_ceo_conn()
    cc.execute("DELETE FROM branch_finished_stock WHERE branch_id = ?", (branch_id,))
    cc.execute("DELETE FROM branch_ingredients WHERE branch_id = ?", (branch_id,))
    cc.commit()
    cc.close()
    add_audit_log(user["name"], f"Deleted branch permanently: {branch_id}")
    return {"status": "deleted"}


@app.get("/api/receipts")
def list_receipts():
    oc = get_owner_conn()
    rows = [dict(r) for r in oc.execute("SELECT * FROM receipts ORDER BY timestamp DESC LIMIT 200").fetchall()]
    oc.close()
    return {"receipts": rows}


@app.post("/api/stock/add")
def add_stock(req: StockUpdateReq, user: dict = Depends(require_roles(["OWNER", "CEO", "MANAGER"]))):
    cc = get_ceo_conn()
    if req.item_type == "finished":
        cc.execute(
            "UPDATE branch_finished_stock SET qty = qty + ? WHERE branch_id = ? AND item_id = ?",
            (int(req.qty_delta), req.branch_id, req.item_key),
        )
    else:
        cc.execute(
            "INSERT INTO branch_ingredients (branch_id, name, qty) VALUES (?, ?, ?) ON CONFLICT(branch_id, name) DO UPDATE SET qty = qty + ?",
            (req.branch_id, req.item_key, req.qty_delta, req.qty_delta),
        )
    cc.commit()
    cc.close()
    add_audit_log(user["name"], f"Added {req.qty_delta} to {req.item_key} ({req.item_type}) at {req.branch_id}")
    return {"status": "stock_updated"}


@app.put("/api/stock/price")
def update_product_price(req: PriceUpdateReq, user: dict = Depends(require_roles(["OWNER", "CEO"]))):
    cc = get_ceo_conn()
    if req.apply_all:
        cc.execute("UPDATE branch_finished_stock SET price = ? WHERE item_id = ?", (req.new_price, req.item_id))
    else:
        cc.execute("UPDATE branch_finished_stock SET price = ? WHERE branch_id = ? AND item_id = ?", (req.new_price, req.branch_id, req.item_id))
    cc.commit()
    cc.close()
    add_audit_log(user["name"], f"Updated price of {req.item_id} to KSh {req.new_price} ({'All Branches' if req.apply_all else req.branch_id})")
    return {"status": "price_updated"}


@app.post("/api/stock/item")
def add_catalog_item(req: CatalogItemReq, user: dict = Depends(require_roles(["OWNER"]))):
    cc = get_ceo_conn()
    if req.item_type == "ingredient":
        key = f"{req.name} ({req.unit_or_price})" if req.unit_or_price else req.name
        cc.execute("INSERT OR REPLACE INTO branch_ingredients (branch_id, name, qty) VALUES (?, ?, ?)", (req.branch_id, key, req.qty))
    else:
        item_id = "".join(c if c.isalnum() else "_" for c in req.name.lower().strip())
        try:
            price = float(req.unit_or_price or 100)
        except ValueError:
            price = 100.0
        cc.execute(
            "INSERT OR REPLACE INTO branch_finished_stock (branch_id, item_id, name, price, qty) VALUES (?, ?, ?, ?, ?)",
            (req.branch_id, item_id, req.name.strip(), price, int(req.qty)),
        )
    cc.commit()
    cc.close()
    add_audit_log(user["name"], f"Owner added {req.item_type} '{req.name}' to {req.branch_id}")
    return {"status": "item_added"}


@app.delete("/api/stock/item")
def delete_catalog_item(req: CatalogDeleteReq, user: dict = Depends(require_roles(["OWNER"]))):
    cc = get_ceo_conn()
    if req.item_type == "finished":
        cc.execute("DELETE FROM branch_finished_stock WHERE branch_id = ? AND item_id = ?", (req.branch_id, req.item_key))
    else:
        cc.execute("DELETE FROM branch_ingredients WHERE branch_id = ? AND name = ?", (req.branch_id, req.item_key))
    cc.commit()
    cc.close()
    add_audit_log(user["name"], f"Owner deleted {req.item_type} '{req.item_key}' from {req.branch_id}")
    return {"status": "item_deleted"}


@app.post("/api/sales")
def record_sale(req: SaleRequest):
    if req.method in ("M-PESA Till", "M-PESA Paybill"):
        tx_type = "CustomerBuyGoodsOnline" if req.method == "M-PESA Till" else "CustomerPayBillOnline"
        try:
            stk_response = initiate_stk_push(
                req.phone,
                int(req.total),
                f"JFF-{req.branch_name.upper()}",
                tx_type,
                party_b=req.till_or_paybill,
            )
        except ValueError as err:
            raise HTTPException(500, detail={"errorMessage": str(err)})
        checkout_request_id = stk_response.get("CheckoutRequestID")
        if not checkout_request_id:
            raise HTTPException(502, detail=stk_response)
        ref = checkout_request_id
        payment_status = "PENDING_STK"
    elif req.method == "Airtel Money":
        checkout_request_id = None
        ref = f"AM-{random.randint(100000, 999999)}"
        payment_status = "CONFIRMED"
        stk_response = None
    else:
        checkout_request_id = None
        ref = f"CASH-{random.randint(1000, 9999)}"
        payment_status = "CONFIRMED"
        stk_response = None

    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    rec_id = f"JFF-{random.randint(10000, 99999)}"
    oc = get_owner_conn()
    oc.execute(
        "INSERT INTO receipts (id, timestamp, branch_id, branch_name, manager_name, method, ref, checkout_request_id, payment_status, phone, items_json, total) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (rec_id, ts, req.branch_id, req.branch_name, req.manager_name, req.method, ref, checkout_request_id, payment_status, normalize_kenya_phone(req.phone), json.dumps(req.items), req.total),
    )
    oc.commit()
    oc.close()

    # Deduct finished stock and recipe ingredients in CEO operations DB
    cc = get_ceo_conn()
    for item in req.items:
        qty = int(item.get("qty", 0))
        item_name = item.get("name", "")
        cat_match = next((m for m in MENU_CATALOG if m["name"].lower() == item_name.lower()), None)
        if cat_match:
            cc.execute(
                "UPDATE branch_finished_stock SET qty = MAX(0, qty - ?) WHERE branch_id = ? AND item_id = ?",
                (qty, req.branch_id, cat_match["id"]),
            )
            for ing, amt in cat_match["recipe"].items():
                cc.execute(
                    "UPDATE branch_ingredients SET qty = MAX(0, qty - ?) WHERE branch_id = ? AND name = ?",
                    (amt * qty, req.branch_id, ing),
                )
    cc.commit()
    cc.close()

    add_audit_log(req.manager_name, f"Sale {rec_id} (KSh {req.total}) at {req.branch_name} via {req.method}")
    if payment_status == "CONFIRMED" and req.phone:
        dispatch_sms(req.phone, f"Jupiter Fast Foodz Receipt {rec_id}: KSh {req.total} ({ref}). Served by {req.manager_name}.")
    return {
        "receipt_id": rec_id,
        "ref": ref,
        "checkout_request_id": checkout_request_id,
        "payment_status": payment_status,
        "stk_response": stk_response,
        "served_by": req.manager_name,
    }


@app.post("/api/mpesa/callback")
async def mpesa_callback(request: Request):
    body = await request.json()
    cb = body.get("Body", {}).get("stkCallback", {})
    checkout_id = cb.get("CheckoutRequestID", "")
    merchant_id = cb.get("MerchantRequestID", "")
    result_code = cb.get("ResultCode", -1)
    result_desc = cb.get("ResultDesc", "")

    meta = {item.get("Name"): item.get("Value") for item in cb.get("CallbackMetadata", {}).get("Item", [])}
    mpesa_ref = meta.get("MpesaReceiptNumber", "")
    amount = meta.get("Amount", 0)
    phone = str(meta.get("PhoneNumber", ""))
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    oc = get_owner_conn()
    oc.execute(
        """INSERT OR REPLACE INTO mpesa_callbacks
           (checkout_request_id, merchant_request_id, result_code, result_desc, mpesa_receipt_number, amount, phone_number, raw_json, received_at)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        (checkout_id, merchant_id, result_code, result_desc, mpesa_ref, amount, phone, json.dumps(body), now),
    )
    if result_code == 0 and mpesa_ref:
        oc.execute("UPDATE receipts SET ref = ?, payment_status = 'CONFIRMED' WHERE checkout_request_id = ?", (mpesa_ref, checkout_id))
        row = oc.execute("SELECT id, manager_name, total FROM receipts WHERE checkout_request_id = ?", (checkout_id,)).fetchone()
        if row and phone:
            dispatch_sms(phone, f"Jupiter Fast Foodz Receipt {row['id']}: KSh {row['total']} confirmed ({mpesa_ref}). Served by {row['manager_name']}.")
    else:
        oc.execute("UPDATE receipts SET payment_status = 'FAILED' WHERE checkout_request_id = ?", (checkout_id,))
    oc.commit()
    oc.close()
    return {"ResultCode": 0, "ResultDesc": "Accepted"}


@app.get("/api/mpesa/status/{checkout_request_id}")
def mpesa_status(checkout_request_id: str):
    oc = get_owner_conn()
    row = oc.execute("SELECT * FROM mpesa_callbacks WHERE checkout_request_id = ?", (checkout_request_id,)).fetchone()
    oc.close()
    if not row:
        return {"status": "PENDING"}
    return {
        "status": "CONFIRMED" if row["result_code"] == 0 else "FAILED",
        "mpesa_receipt_number": row["mpesa_receipt_number"],
        "result_desc": row["result_desc"],
    }


@app.put("/api/deductions")
def update_deductions(req: DeductionUpdate, user: dict = Depends(require_roles(["OWNER"]))):
    if req.food_packaging_pct + req.overhead_pct + req.salaries_pct > 100:
        raise HTTPException(400, "Total deductions cannot exceed 100%")
    oc = get_owner_conn()
    oc.execute(
        "UPDATE deduction_rules SET food_packaging_pct = ?, overhead_pct = ?, salaries_pct = ? WHERE id = 1",
        (req.food_packaging_pct, req.overhead_pct, req.salaries_pct),
    )
    oc.commit()
    oc.close()
    add_audit_log(user["name"], f"Owner updated deductions: Food {req.food_packaging_pct}%, Overhead {req.overhead_pct}%, Salaries {req.salaries_pct}%")
    return {"status": "updated"}


@app.post("/api/employees")
def employ_staff(emp: EmployeeCreate, user: dict = Depends(require_roles(["OWNER", "CEO"]))):
    svc = f"JFF-{emp.branch_id[:3].upper()}-{random.randint(100, 999)}"
    cc = get_ceo_conn()
    cc.execute(
        "INSERT INTO employees (id, service_no, name, id_number, phone, branch_id, username, password_hash, role, status) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (f"emp_{random.randint(10000,99999)}", svc, emp.name, emp.id_number, emp.phone, emp.branch_id, None, None, "STAFF", "ACTIVE"),
    )
    cc.commit()
    cc.close()
    dispatch_sms(emp.phone, f"Congratulations {emp.name}! Officially employed at Jupiter Fast Foodz. Service No: {svc}.")
    add_audit_log(user["name"], f"Employed {emp.name} ({svc}) at {emp.branch_id}")
    return {"service_no": svc, "status": "ACTIVE"}


@app.post("/api/employees/{emp_id}/manager")
def assign_manager(emp_id: str, req: ManagerAssignReq, user: dict = Depends(require_roles(["OWNER", "CEO"]))):
    cc = get_ceo_conn()
    emp = cc.execute("SELECT * FROM employees WHERE id = ? AND status = 'ACTIVE'", (emp_id,)).fetchone()
    if not emp:
        cc.close()
        raise HTTPException(404, "Employee not found")
    cc.execute("UPDATE employees SET role = 'STAFF', username = NULL, password_hash = NULL WHERE branch_id = ? AND role = 'MANAGER'", (emp["branch_id"],))
    cc.execute("UPDATE employees SET role = 'MANAGER', username = ?, password_hash = ? WHERE id = ?", (req.username, hash_pw(req.password), emp_id))
    cc.commit()
    cc.close()
    oc = get_owner_conn()
    oc.execute("UPDATE branches SET manager_id = ? WHERE id = ?", (emp_id, emp["branch_id"]))
    oc.commit()
    oc.close()
    dispatch_sms(emp["phone"], f"Jupiter Fast Foodz: You have been appointed Branch Manager. Username: {req.username}.")
    add_audit_log(user["name"], f"Appointed {emp['name']} as Branch Manager of {emp['branch_id']}")
    return {"status": "manager_assigned"}


@app.post("/api/employees/{emp_id}/fire")
def fire_employee(emp_id: str, user: dict = Depends(require_roles(["OWNER", "CEO"]))):
    cc = get_ceo_conn()
    emp = cc.execute("SELECT * FROM employees WHERE id = ?", (emp_id,)).fetchone()
    if not emp:
        cc.close()
        raise HTTPException(404, "Employee not found")
    cc.execute("UPDATE employees SET status = 'FIRED' WHERE id = ?", (emp_id,))
    cc.commit()
    cc.close()
    dispatch_sms(emp["phone"], f"Jupiter Fast Foodz Notice: Your employment ({emp['service_no']}) has been terminated effective immediately.")
    add_audit_log(user["name"], f"Fired employee {emp['name']} ({emp['service_no']}). Ready for data erasure.")
    return {"status": "FIRED"}


@app.delete("/api/employees/{emp_id}/erase")
def erase_fired_employee(emp_id: str, user: dict = Depends(require_roles(["OWNER", "CEO"]))):
    cc = get_ceo_conn()
    row = cc.execute("SELECT name, service_no FROM employees WHERE id = ?", (emp_id,)).fetchone()
    if not row:
        cc.close()
        raise HTTPException(404, "Employee not found")
    cc.execute("DELETE FROM employees WHERE id = ?", (emp_id,))
    cc.execute("DELETE FROM sms_logs WHERE message LIKE ? OR message LIKE ?", (f"%{row['name']}%", f"%{row['service_no']}%"))
    cc.commit()
    cc.close()
    oc = get_owner_conn()
    oc.execute("UPDATE branches SET manager_id = NULL WHERE manager_id = ?", (emp_id,))
    oc.execute("DELETE FROM audit_logs WHERE action LIKE ? OR action LIKE ?", (f"%{row['name']}%", f"%{row['service_no']}%"))
    oc.commit()
    oc.close()
    return {"erased": True}


@app.post("/api/owner/company-sale-reset")
def company_sale_reset(user: dict = Depends(require_roles(["OWNER"]))):
    cc = get_ceo_conn()
    cc.execute("DELETE FROM employees")
    cc.execute("DELETE FROM ceo_account")
    cc.execute("DELETE FROM branch_finished_stock")
    cc.execute("DELETE FROM branch_ingredients")
    cc.execute("DELETE FROM otp_codes")
    cc.execute("DELETE FROM sms_logs")
    cc.commit()
    cc.close()
    oc = get_owner_conn()
    oc.execute("DELETE FROM owner_account")
    oc.execute("DELETE FROM receipts")
    oc.execute("DELETE FROM mpesa_callbacks")
    oc.execute("DELETE FROM audit_logs")
    oc.execute("DELETE FROM branches")
    for bid, bname in [("nairobi", "Nairobi"), ("nakuru", "Nakuru"), ("mombasa", "Mombasa"), ("kisumu", "Kisumu")]:
        oc.execute("INSERT INTO branches (id, name, till, paybill, manager_id) VALUES (?, ?, '', '', NULL)", (bid, bname))
    oc.execute("UPDATE deduction_rules SET food_packaging_pct = 40.00, overhead_pct = 34.39, salaries_pct = 10.00 WHERE id = 1")
    oc.commit()
    oc.close()
    return {"status": "Complete system wipe finished. Ready for new owner first-time setup."}


@app.post("/api/owner/reset-audits")
def reset_audits(user: dict = Depends(require_roles(["OWNER"]))):
    cc = get_ceo_conn()
    cc.execute("DELETE FROM sms_logs")
    cc.commit()
    cc.close()
    oc = get_owner_conn()
    oc.execute("DELETE FROM audit_logs")
    oc.commit()
    oc.close()
    return {"status": "Notifications and audits cleared"}
