import io
import json
import os
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import RequestEntityTooLarge
from openpyxl import Workbook
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
DATABASE = BASE_DIR / "instance" / "cpsb.db"
UPLOAD_DIR.mkdir(exist_ok=True)
DATABASE.parent.mkdir(exist_ok=True)

app = Flask(__name__, static_folder="static", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
TIMEZONE = ZoneInfo("Africa/Nairobi")

MODULES = {
    "files": "file",
    "correspondence": "letter",
    "minutes": "meeting",
    "documents": "document",
    "movements": "file",
    "users": "user",
    "recruitments": "recruitment",
    "disciplinary": "disciplinary",
    "departments": "department",
}


def module_label(table):
    return "correspondence" if table == "correspondence" else table[:-1]


@app.errorhandler(RequestEntityTooLarge)
def upload_too_large(error):
    return jsonify({"error": "The selected upload exceeds the 100 MB limit."}), 413


def db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def now():
    return datetime.now(TIMEZONE).replace(microsecond=0).isoformat()


def setup_database():
    with db() as connection:
        for table in (*MODULES, "audit", "settings"):
            connection.execute(
                f"CREATE TABLE IF NOT EXISTS {table} (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )
        users = connection.execute("SELECT * FROM users").fetchall()
        has_default_admin = any(
            json.loads(record["data"]).get("email", "").lower() == "admin@county.go.ke"
            for record in users
        )
        if not has_default_admin:
            user = {"name": "System Administrator", "email": "admin@county.go.ke", "role": "superadmin", "department": "Administration", "active": True, "password_hash": generate_password_hash("Admin@123")}
            save(connection, "users", user)


def rows(table):
    with db() as connection:
        records = connection.execute(f"SELECT * FROM {table} ORDER BY id DESC").fetchall()
    return [record_to_dict(record) for record in records]


def record_to_dict(record):
    item = json.loads(record["data"])
    item.update({"id": record["id"], "created_at": record["created_at"], "updated_at": record["updated_at"]})
    item.pop("password_hash", None)
    if "deleted_record" in item:
        item.pop("deleted_record", None)
        item["recoverable"] = bool(item.get("record_table")) and item.get("record_table") != "users" and not item.get("recovered_at")
    return item


def save(connection, table, data, record_id=None):
    timestamp = now()
    serialized = json.dumps(data)
    if record_id:
        connection.execute(f"UPDATE {table} SET data=?, updated_at=? WHERE id=?", (serialized, timestamp, record_id))
        row = connection.execute(f"SELECT * FROM {table} WHERE id=?", (record_id,)).fetchone()
    else:
        cursor = connection.execute(f"INSERT INTO {table} (data, created_at, updated_at) VALUES (?, ?, ?)", (serialized, timestamp, timestamp))
        row = connection.execute(f"SELECT * FROM {table} WHERE id=?", (cursor.lastrowid,)).fetchone()
    return record_to_dict(row)


def audit(connection, action, target, category, details=None):
    event = {"user_name": request.headers.get("X-User", "System Administrator"), "action": action, "target": target, "type": category, "timestamp": now()}
    if details:
        event.update(details)
    return save(connection, "audit", event)


def payload():
    data = request.get_json(silent=True) or request.form.to_dict()
    upload = next(iter(request.files.values()), None)
    if upload and upload.filename:
        original_name = secure_filename(upload.filename)
        extension = Path(original_name).suffix
        filename = f"{uuid.uuid4().hex}{extension}"
        upload.save(UPLOAD_DIR / filename)
        data["attachment_path"] = filename
        data["file_path"] = filename
        data["attachment_name"] = original_name
        data["attachment_content_type"] = upload.mimetype
        data["size"] = f"{(UPLOAD_DIR / filename).stat().st_size / 1024:.1f} KB"
    return {key: value for key, value in data.items() if value not in (None, "")}


def reference(prefix, table):
    return f"{prefix}/{datetime.now(TIMEZONE).year}/{len(rows(table)) + 1:04d}"


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.post("/api/auth/login")
def login():
    credentials = request.get_json() or {}
    email = credentials.get("email", "").lower()
    with db() as connection:
        records = connection.execute("SELECT * FROM users").fetchall()
    for record in records:
        user = json.loads(record["data"])
        if user.get("email", "").lower() == email and check_password_hash(user.get("password_hash", ""), credentials.get("password", "")):
            return jsonify({"access_token": uuid.uuid4().hex, "user": record_to_dict(record)})
    return jsonify({"message": "Invalid email or password"}), 401


@app.route("/api/settings", methods=["GET", "PUT"])
def settings():
    with db() as connection:
        record = connection.execute("SELECT * FROM settings WHERE id=1").fetchone()
        if request.method == "GET":
            return jsonify(record_to_dict(record) if record else {"id": 1, "values": {}})
        values = request.get_json(silent=True) or {}
        item = save(connection, "settings", {"values": values}, 1 if record else None)
        audit(connection, "Updated system settings", "System configuration", "system")
    return jsonify(item)


@app.route("/api/<table>", methods=["GET", "POST"])
def collection(table):
    if table == "audit":
        return jsonify(rows("audit"))
    if table not in MODULES:
        return jsonify({"message": "Unknown module"}), 404
    if request.method == "GET":
        return jsonify(rows(table))
    data = payload()
    defaults = {
        "files": {"number": reference("CPSB/FILE", "files"), "status": "active", "docs": 0, "last_movement": now()},
        "correspondence": {"ref": reference("COR", "correspondence"), "status": "pending", "date": now()[:10]},
        "minutes": {"uploaded": now()[:10], "status": "Draft"},
        "documents": {"uploaded": now()[:10]},
        "recruitments": {"ref": reference("REC", "recruitments"), "status": "Draft"},
        "disciplinary": {"ref": reference("DIS", "disciplinary"), "status": "Under Review"},
        "departments": {"active": True},
        "users": {"active": True},
        "movements": {"created_at": now()},
    }
    for key, value in defaults.get(table, {}).items():
        data.setdefault(key, value)
    if table == "users" and data.get("password"):
        data["password_hash"] = generate_password_hash(data.pop("password"))
    with db() as connection:
        item = save(connection, table, data)
        if table == "movements":
            file_number = data.get("file_number")
            if file_number:
                matching = connection.execute("SELECT * FROM files").fetchall()
                for record in matching:
                    record_data = json.loads(record["data"])
                    if record_data.get("number") == file_number:
                        record_data["status"] = data.get("status", "").lower()
                        record_data["last_movement"] = now()
                        save(connection, "files", record_data, record["id"])
        audit(connection, f"Created {module_label(table)}", data.get("number") or data.get("ref") or data.get("name") or data.get("title") or data.get("code", ""), MODULES[table], {"record_table": table, "record_id": item["id"]})
    return jsonify(item), 201


@app.route("/api/<table>/<int:record_id>", methods=["GET", "PUT", "PATCH", "DELETE"])
def item(table, record_id):
    if table not in MODULES:
        return jsonify({"message": "Unknown module"}), 404
    with db() as connection:
        record = connection.execute(f"SELECT * FROM {table} WHERE id=?", (record_id,)).fetchone()
        if not record:
            return jsonify({"message": "Record not found"}), 404
        if request.method == "GET":
            return jsonify(record_to_dict(record))
        existing = json.loads(record["data"])
        if request.method == "DELETE":
            connection.execute(f"DELETE FROM {table} WHERE id=?", (record_id,))
            deleted_record = dict(existing)
            deleted_record.pop("password_hash", None)
            audit(connection, f"Deleted {module_label(table)}", existing.get("number") or existing.get("ref") or existing.get("name") or existing.get("title", ""), MODULES[table], {"record_table": table, "deleted_record": deleted_record})
            return "", 204
        existing.update(payload())
        if table == "users" and existing.get("password"):
            existing["password_hash"] = generate_password_hash(existing.pop("password"))
        updated = save(connection, table, existing, record_id)
        audit(connection, f"Updated {module_label(table)}", existing.get("number") or existing.get("ref") or existing.get("name") or existing.get("title", ""), MODULES[table], {"record_table": table, "record_id": record_id})
    return jsonify(updated)


@app.delete("/api/audit/<int:record_id>")
def delete_audit_notification(record_id):
    """Remove an audit entry after it has been dismissed as a notification."""
    with db() as connection:
        record = connection.execute("SELECT id FROM audit WHERE id=?", (record_id,)).fetchone()
        if not record:
            return jsonify({"message": "Notification not found"}), 404
        connection.execute("DELETE FROM audit WHERE id=?", (record_id,))
    return "", 204


@app.post("/api/audit/<int:record_id>/recover")
def recover_deleted_record(record_id):
    with db() as connection:
        audit_record = connection.execute("SELECT * FROM audit WHERE id=?", (record_id,)).fetchone()
        if not audit_record:
            return jsonify({"message": "Audit entry not found"}), 404
        event = json.loads(audit_record["data"])
        table = event.get("record_table")
        deleted_record = event.get("deleted_record")
        if not table or table not in MODULES or not isinstance(deleted_record, dict):
            return jsonify({"message": "This audit entry does not contain a recoverable record"}), 400
        if table == "users":
            return jsonify({"message": "Deleted user accounts must be recreated with a new password"}), 400
        if event.get("recovered_at"):
            return jsonify({"message": "This record has already been recovered"}), 409
        restored = save(connection, table, deleted_record)
        event["recovered_at"] = now()
        event["recovered_record_id"] = restored["id"]
        save(connection, "audit", event, record_id)
        audit(connection, f"Recovered {module_label(table)}", restored.get("number") or restored.get("ref") or restored.get("name") or restored.get("title") or restored.get("code", ""), MODULES[table], {"record_table": table, "record_id": restored["id"]})
    return jsonify(restored), 201


@app.get("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOAD_DIR, filename, as_attachment=False)


@app.post("/api/reports/generate")
def report():
    requested = (request.get_json() or {}).get("type", "combined")
    tables = list(MODULES) if requested == "combined" else ["recruitments" if requested == "recruitment" else requested]
    workbook = Workbook()
    workbook.remove(workbook.active)
    for table in tables:
        if table not in MODULES:
            continue
        sheet = workbook.create_sheet(table.title())
        data = rows(table)
        keys = sorted({key for item in data for key in item if key not in {"password_hash"}})
        sheet.append(keys)
        for item in data:
            sheet.append([item.get(key, "") for key in keys])
    output = io.BytesIO()
    workbook.save(output)
    output.seek(0)
    from flask import send_file
    return send_file(output, as_attachment=True, download_name=f"cpsb_{requested}_report.xlsx", mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


setup_database()

if __name__ == "__main__":
    app.run(debug=True)
