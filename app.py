import io
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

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

ROLE_PERMISSIONS = {
    "superadmin": set(MODULES) | {"audit", "settings", "reports"},
    "administrator": set(MODULES) | {"audit", "settings", "reports"},
    "registry": {"files", "correspondence", "movements", "minutes", "documents", "reports"},
    "registry officer": {"files", "correspondence", "movements", "minutes", "documents", "reports"},
    "hr": {"files", "correspondence", "movements", "documents", "recruitments", "disciplinary", "departments", "reports"},
    "head": {"files", "correspondence", "movements", "documents", "recruitments", "disciplinary", "departments", "reports"},
    "department officer": {"files", "correspondence", "movements", "documents", "recruitments", "disciplinary", "departments", "reports"},
    "secretary": {"files", "correspondence", "movements", "minutes", "documents", "reports"},
    "board secretary": {"files", "correspondence", "movements", "minutes", "documents", "reports"},
}

ROLE_ALIASES = {
    "administrator": "superadmin",
    "registry officer": "registry",
    "head": "hr",
    "department officer": "hr",
    "board secretary": "secretary",
}

ACTIVE_SESSIONS = {}


@app.errorhandler(RequestEntityTooLarge)
def upload_too_large(error):
    return jsonify({"error": "The selected upload exceeds the 100 MB limit."}), 413


def db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def now():
    return datetime.now(timezone.utc).isoformat()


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
    return item


def current_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    user = ACTIVE_SESSIONS.get(token)
    return user, token


def normalize_role(role):
    value = str(role or "").strip().lower()
    return ROLE_ALIASES.get(value, value)


def permission_for(table):
    return table if table != "movements" else "movements"


def require_access(table, write=False):
    user, _ = current_user()
    if not user:
        return None, (jsonify({"error": "Authentication required"}), 401)
    if table in {"users", "audit"} and not write:
        return user, None
    role = normalize_role(user.get("role"))
    allowed = ROLE_PERMISSIONS.get(role, set())
    if permission_for(table) not in allowed:
        return None, (jsonify({"error": "You do not have permission to access this module"}), 403)
    if write and table == "users" and role != "superadmin":
        return None, (jsonify({"error": "Only a system administrator can manage users"}), 403)
    return user, None


def user_by_identifier(identifier, connection):
    value = str(identifier or "").strip().lower()
    if not value:
        return None
    for record in connection.execute("SELECT * FROM users").fetchall():
        user = json.loads(record["data"])
        if value in {str(record["id"]), user.get("email", "").lower(), user.get("username", "").lower(), user.get("name", "").lower()}:
            user["id"] = record["id"]
            return user
    return None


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


def audit(connection, action, target, category):
    save(connection, "audit", {"user_name": request.headers.get("X-User", "System Administrator"), "action": action, "target": target, "type": category, "timestamp": now()})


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


def attach_saved_document(data, connection):
    path = data.get("existing_document_path")
    if not path:
        return
    for table in MODULES:
        for record in connection.execute(f"SELECT * FROM {table}").fetchall():
            saved = json.loads(record["data"])
            if path in {saved.get("file_path"), saved.get("attachment_path")}:
                data["file_path"] = path
                data["attachment_path"] = path
                data.setdefault("attachment_name", saved.get("attachment_name") or saved.get("name") or saved.get("title"))
                return


def movement_document(data, connection):
    if data.get("attachment_path") or data.get("document_path"):
        return data.get("attachment_path") or data.get("document_path"), data.get("attachment_name")
    identifier = str(data.get("file_number", "")).strip()
    for table in ("files", "documents", "minutes", "correspondence"):
        for record in connection.execute(f"SELECT * FROM {table}").fetchall():
            saved = json.loads(record["data"])
            names = {str(saved.get(key, "")).strip() for key in ("number", "ref", "name", "title", "subject")}
            path = saved.get("attachment_path") or saved.get("file_path")
            if identifier in names and path:
                return path, saved.get("attachment_name") or saved.get("name") or saved.get("title")
    return None, None


def reference(prefix, table):
    return f"{prefix}/{datetime.now().year}/{len(rows(table)) + 1:04d}"


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.post("/api/auth/login")
def login():
    credentials = request.get_json() or {}
    identifier = str(credentials.get("identifier") or credentials.get("email") or credentials.get("username") or "").strip().lower()
    with db() as connection:
        records = connection.execute("SELECT * FROM users").fetchall()
    for record in records:
        user = json.loads(record["data"])
        identifiers = {user.get("email", "").lower(), user.get("username", "").lower()}
        if identifier in identifiers and user.get("active", True) is not False and check_password_hash(user.get("password_hash", ""), credentials.get("password", "")):
            safe_user = record_to_dict(record)
            token = uuid.uuid4().hex
            ACTIVE_SESSIONS[token] = safe_user
            return jsonify({"access_token": token, "user": safe_user})
    return jsonify({"message": "Invalid email or password"}), 401


@app.put("/api/auth/password")
def change_password():
    user, token = current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401
    values = request.get_json(silent=True) or {}
    old_password = str(values.get("old_password") or "")
    new_password = str(values.get("new_password") or "")
    confirm_password = str(values.get("confirm_new_password") or "")
    if not old_password or not new_password or not confirm_password:
        return jsonify({"error": "All password fields are required"}), 400
    if new_password != confirm_password:
        return jsonify({"error": "New passwords do not match"}), 400
    if len(new_password) < 6:
        return jsonify({"error": "New password must be at least 6 characters"}), 400
    if old_password == new_password:
        return jsonify({"error": "New password must differ from the old password"}), 400

    with db() as connection:
        record = connection.execute("SELECT * FROM users WHERE id=?", (user.get("id"),)).fetchone()
        if not record:
            return jsonify({"error": "User account not found"}), 404
        existing = json.loads(record["data"])
        if not check_password_hash(existing.get("password_hash", ""), old_password):
            return jsonify({"error": "Old password is incorrect"}), 400
        existing["password_hash"] = generate_password_hash(new_password)
        updated = save(connection, "users", existing, record["id"])
        audit(connection, "Changed account password", existing.get("email") or existing.get("name", ""), "user")
        ACTIVE_SESSIONS[token] = updated
    return jsonify({"message": "Password changed successfully", "user": updated})


@app.route("/api/settings", methods=["GET", "PUT"])
def settings():
    user, error = require_access("settings", write=request.method == "PUT")
    if error:
        return error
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
    user, error = require_access(table, write=request.method == "POST")
    if error:
        return error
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
    if table == "users":
        data.setdefault("username", data.get("email", "").split("@")[0])
    with db() as connection:
        attach_saved_document(data, connection)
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
                recipient = user_by_identifier(data.get("to_user"), connection)
                document_path, document_name = movement_document(data, connection)
                notification = {
                    "user_name": user.get("name", "System"),
                    "action": "Document sent to you" if recipient else "Document movement recorded",
                    "target": f"{data.get('file_number', 'Document')} was sent to {data.get('to_user', 'the next user')}.",
                    "type": "movement",
                    "timestamp": now(),
                }
                if recipient:
                    notification["recipient_id"] = recipient["id"]
                if document_path:
                    notification["document_path"] = document_path
                if document_name:
                    notification["document_name"] = document_name
                if data.get("attachment_path"):
                    notification["action"] = "Document moved and uploaded"
                save(connection, "audit", notification)
        audit(connection, f"Created {table[:-1]}", data.get("number") or data.get("ref") or data.get("name") or data.get("title") or data.get("code", ""), MODULES[table])
    return jsonify(item), 201


@app.get("/api/notifications")
def notifications():
    user, _ = current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401
    entries = [
        entry for entry in rows("audit")
        if entry.get("type") == "movement"
        and str(entry.get("recipient_id")) == str(user.get("id"))
    ]
    return jsonify(entries)


@app.route("/api/<table>/<int:record_id>", methods=["GET", "PUT", "PATCH", "DELETE"])
def item(table, record_id):
    user, error = require_access(table, write=request.method != "GET")
    if error:
        return error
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
            audit(connection, f"Deleted {table[:-1]}", existing.get("number") or existing.get("ref") or existing.get("name") or existing.get("title", ""), MODULES[table])
            return "", 204
        existing.update(payload())
        if table == "users" and existing.get("password"):
            existing["password_hash"] = generate_password_hash(existing.pop("password"))
        updated = save(connection, table, existing, record_id)
        audit(connection, f"Updated {table[:-1]}", existing.get("number") or existing.get("ref") or existing.get("name") or existing.get("title", ""), MODULES[table])
    return jsonify(updated)


@app.delete("/api/audit/<int:record_id>")
def delete_audit_notification(record_id):
    """Remove an audit entry after it has been dismissed as a notification."""
    user, _ = current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401
    with db() as connection:
        record = connection.execute("SELECT * FROM audit WHERE id=?", (record_id,)).fetchone()
        if not record:
            return jsonify({"message": "Notification not found"}), 404
        if str(json.loads(record["data"]).get("recipient_id")) != str(user.get("id")):
            return jsonify({"error": "You can only remove your own notifications"}), 403
        connection.execute("DELETE FROM audit WHERE id=?", (record_id,))
    return "", 204


@app.get("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOAD_DIR, filename, as_attachment=False)


@app.post("/api/reports/generate")
def report():
    user, error = require_access("reports")
    if error:
        return error
    filters = request.get_json() or {}
    requested = filters.get("type", "combined")
    tables = list(MODULES) if requested == "combined" else ["recruitments" if requested == "recruitment" else requested]
    workbook = Workbook()
    workbook.remove(workbook.active)
    for table in tables:
        if table not in MODULES:
            continue
        sheet = workbook.create_sheet(table.title())
        data = filter_report_rows(rows(table), filters)
        keys = sorted({key for item in data for key in item if key not in {"password_hash"}})
        sheet.append(keys)
        for item in data:
            sheet.append([item.get(key, "") for key in keys])
    output = io.BytesIO()
    workbook.save(output)
    output.seek(0)
    from flask import send_file
    return send_file(output, as_attachment=True, download_name=f"cpsb_{requested}_report.xlsx", mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def filter_report_rows(records, filters):
    department = str(filters.get("department", "")).strip().lower()
    status = str(filters.get("status", "")).strip().lower()
    start = str(filters.get("start", "")).strip()
    end = str(filters.get("end", "")).strip()
    result = []
    for record in records:
        date_value = str(record.get("date") or record.get("uploaded") or record.get("created_at") or "")
        if start and date_value < start:
            continue
        if end and date_value > end:
            continue
        if department and department not in str(record.get("department", "")).lower():
            continue
        if status and status != str(record.get("status", "")).lower():
            continue
        result.append(record)
    return result


setup_database()

if __name__ == "__main__":
    app.run(debug=True)