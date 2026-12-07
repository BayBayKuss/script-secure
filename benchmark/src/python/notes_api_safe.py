import ipaddress
import os
import sqlite3
import subprocess
from urllib.parse import urlparse

import requests
import yaml
from flask import Flask, abort, jsonify, request, send_from_directory, session
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ["NOTES_SECRET_KEY"]
DB_PATH = os.environ.get("NOTES_DB", "notes.db")
ATTACHMENT_DIR = "/srv/notes/attachments"
SORT_COLUMNS = {"title": "title", "created": "created_at", "updated": "updated_at"}
WEBHOOK_HOSTS = {"hooks.slack.com", "discord.com"}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def current_user_id():
    user_id = session.get("user_id")
    if user_id is None:
        abort(401)
    return user_id


@app.get("/api/notes")
def list_notes():
    user_id = current_user_id()
    sort = SORT_COLUMNS.get(request.args.get("sort", "created"), "created_at")
    rows = get_db().execute(f"SELECT id, title FROM notes WHERE owner_id = ? ORDER BY {sort}", (user_id,)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/notes/<int:note_id>")
def get_note(note_id):
    user_id = current_user_id()
    row = get_db().execute("SELECT id, title, body FROM notes WHERE id = ? AND owner_id = ?",
                           (note_id, user_id)).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.get("/api/notes/<int:note_id>/attachment")
def download_attachment(note_id):
    user_id = current_user_id()
    row = get_db().execute("SELECT file_name FROM attachments WHERE note_id = ? AND owner_id = ?",
                           (note_id, user_id)).fetchone()
    if row is None:
        abort(404)
    return send_from_directory(ATTACHMENT_DIR, secure_filename(row["file_name"]))


@app.get("/api/tools/ping")
def ping():
    current_user_id()
    try:
        host = str(ipaddress.ip_address(request.args.get("host", "")))
    except ValueError:
        abort(400)
    out = subprocess.run(["ping", "-c", "2", host], capture_output=True, text=True, timeout=10)
    return jsonify(output=out.stdout)


@app.post("/api/notes/import")
def import_notes():
    user_id = current_user_id()
    data = yaml.safe_load(request.data) or {}
    notes = data.get("notes", []) if isinstance(data, dict) else []
    db = get_db()
    for note in notes:
        db.execute("INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
                   (user_id, str(note.get("title", ""))[:200], str(note.get("body", ""))))
    db.commit()
    return jsonify(imported=len(notes))


@app.post("/api/webhooks/test")
def test_webhook():
    current_user_id()
    url = str(request.get_json().get("url", ""))
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in WEBHOOK_HOSTS:
        abort(400)
    resp = requests.post(url, json={"text": "test"}, timeout=5, allow_redirects=False)
    return jsonify(status=resp.status_code)
