import os
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, jsonify, request, send_file, session

app = Flask(__name__)
app.secret_key = os.environ["SHOP_SECRET_KEY"]
DB_PATH = os.environ.get("SHOP_DB", "shop.db")
INVOICE_DIR = "/srv/shop/invoices"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def require_login():
    if "user_id" not in session:
        return jsonify(error="login required"), 401
    return None


@app.get("/api/products")
def list_products():
    category = request.args.get("category", "all")
    sort = request.args.get("sort", "name")
    db = get_db()
    query = "SELECT id, name, price FROM products WHERE category = ? ORDER BY " + sort  # VULN:CWE-89
    rows = db.execute(query, (category,)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/invoices/<int:invoice_id>")
def download_invoice(invoice_id):
    denied = require_login()
    if denied:
        return denied
    db = get_db()
    row = db.execute("SELECT pdf_name FROM invoices WHERE id = ?", (invoice_id,)).fetchone()  # VULN:CWE-639
    if row is None:
        return jsonify(error="not found"), 404
    return send_file(os.path.join(INVOICE_DIR, row["pdf_name"]))


@app.post("/api/cart/checkout")
def checkout():
    denied = require_login()
    if denied:
        return denied
    items = request.get_json()["items"]
    total = sum(item["price"] * item["quantity"] for item in items)  # VULN:CWE-602
    db = get_db()
    db.execute("INSERT INTO orders (user_id, total) VALUES (?, ?)", (session["user_id"], total))
    db.commit()
    return jsonify(total=total)


@app.get("/api/tools/ping")
def ping():
    host = request.args.get("host", "")
    out = subprocess.run(f"ping -c 2 {host}", shell=True, capture_output=True, text=True)  # VULN:CWE-78
    return jsonify(output=out.stdout)


@app.post("/api/catalog/import")
def import_catalog():
    denied = require_login()
    if denied:
        return denied
    if not session.get("is_admin"):
        return jsonify(error="forbidden"), 403
    catalog = yaml.load(request.data, Loader=yaml.Loader)  # VULN:CWE-502
    db = get_db()
    for product in catalog.get("products", []):
        db.execute("INSERT INTO products (name, price, category) VALUES (?, ?, ?)",
                   (product["name"], product["price"], product["category"]))
    db.commit()
    return jsonify(imported=len(catalog.get("products", [])))


@app.post("/api/webhooks/test")
def test_webhook():
    url = request.get_json().get("url")
    resp = requests.get(url, timeout=5)  # VULN:CWE-918
    return jsonify(status=resp.status_code, body=resp.text[:200])
