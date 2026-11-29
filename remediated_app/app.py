import ipaddress
import json
import os
import re
import socket
import sqlite3
from functools import wraps

from flask import (
    Flask, abort, jsonify, redirect, render_template_string, request,
    send_from_directory, session, url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

# No ephemeral or predictable production fallback: fail closed if configuration is absent.
SECRET_KEY = os.environ.get("FLASK_SECRET_KEY")
if not SECRET_KEY or len(SECRET_KEY) < 32:
    raise RuntimeError("Set FLASK_SECRET_KEY to a random value of at least 32 characters.")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("CORP_DB_PATH", os.path.join(BASE_DIR, "portal.db"))
REPORTS_DIR = os.environ.get("CORP_REPORTS_DIR", os.path.join(BASE_DIR, "reports"))
PING_ALLOWED_IPS = {
    ipaddress.ip_address(value.strip())
    for value in os.environ.get("PING_ALLOWED_IPS", "127.0.0.1,::1").split(",")
    if value.strip()
}
if not PING_ALLOWED_IPS:
    raise RuntimeError("PING_ALLOWED_IPS must contain at least one IP address.")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    # Secure remains on by default; only an explicit local APP_ENV=development
    # disables it so the HTTP-only Flask dev server can maintain a session.
    SESSION_COOKIE_SECURE=os.environ.get("APP_ENV", "production").strip().lower() != "development",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=16 * 1024,
)
csrf = CSRFProtect(app)

INDEX_TEMPLATE = """
<h2>CorpPortal Employee &amp; IT Portal (Hardened)</h2>
<p>{{ msg }}</p>
<ul>
  <li><a href="/login">Login</a></li>
  <li><a href="/search?q=sanket">Search Users</a></li>
  <li><a href="/ping?host=127.0.0.1">IT Network Check</a></li>
  <li><a href="/download?file=welcome.txt">Download Notice</a></li>
  <li><a href="/admin/users">Admin User Export</a></li>
  <li><form method="POST" action="/logout">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <button type="submit">Logout</button>
  </form></li>
</ul>
"""

LOGIN_TEMPLATE = """
<h3>Login</h3>
<form method="POST" action="/login">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  Username: <input name="username" autocomplete="username" required><br>
  Password: <input name="password" type="password" autocomplete="current-password" required><br>
  <button type="submit">Login</button>
</form>
"""


def get_db():
    return sqlite3.connect(DB_PATH, timeout=5)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return jsonify({"error": "Authentication required"}), 401
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return jsonify({"error": "Authentication required"}), 401
        if session.get("role") != "admin":
            return jsonify({"error": "Admin privileges required"}), 403
        return fn(*args, **kwargs)
    return wrapper


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(CSRFError)
def handle_csrf_error(_error):
    return jsonify({"error": "CSRF validation failed"}), 400


@app.route("/")
def index():
    msg = request.args.get("msg", "Welcome to CorpPortal")
    return render_template_string(INDEX_TEMPLATE, msg=msg)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or len(username) > 128 or not password or len(password) > 1024:
            return "Invalid credentials", 401

        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            )
            user = cur.fetchone()
        finally:
            conn.close()

        if user and check_password_hash(user[2], password):
            session.clear()
            session.permanent = True
            session["user"] = user[1]
            session["role"] = user[3]
            return redirect(url_for("index", msg=f"Logged in as {user[1]}"), code=303)
        return "Invalid credentials", 401

    response = app.make_response(render_template_string(LOGIN_TEMPLATE))
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"), code=303)


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()
    if len(q) > 100:
        return jsonify({"error": "Search query too long"}), 400
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT username, role, email FROM users WHERE username LIKE ?",
            (f"%{q}%",),
        )
        rows = cur.fetchall()
    finally:
        conn.close()
    return jsonify({"query": q, "results": rows})


@app.route("/ping")
@login_required
def ping_host():
    host = request.args.get("host", "127.0.0.1").strip()
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return jsonify({"error": "Invalid IP address"}), 400

    # Syntax validation is not an SSRF control; destinations must also be allowlisted.
    if ip_obj not in PING_ALLOWED_IPS:
        return jsonify({"error": "Target IP is not allowlisted"}), 403

    try:
        with socket.create_connection((str(ip_obj), 5000), timeout=2):
            status = "reachable"
    except OSError:
        status = "unreachable"
    return jsonify({"host": str(ip_obj), "port": 5000, "status": status})


@app.route("/download")
@login_required
def download_file():
    filename = request.args.get("file", "welcome.txt")
    safe_name = secure_filename(filename)
    if not safe_name or safe_name != filename or "/" in filename or "\\" in filename:
        abort(404)

    reports_root = os.path.realpath(REPORTS_DIR)
    target = os.path.realpath(os.path.join(reports_root, safe_name))
    if os.path.commonpath([reports_root, target]) != reports_root:
        abort(404)
    if not os.path.isfile(target):
        abort(404)
    return send_from_directory(reports_root, safe_name, as_attachment=True)


@app.route("/import_prefs", methods=["POST"])
@login_required
def import_prefs():
    raw_json = request.form.get("data", "{}")
    try:
        prefs = json.loads(raw_json)
    except json.JSONDecodeError:
        return jsonify({"error": "Invalid JSON payload"}), 400

    if not isinstance(prefs, dict):
        return jsonify({"error": "Preferences must be a JSON object"}), 400
    allowed = {"theme", "notifications", "language"}
    if set(prefs) - allowed:
        return jsonify({"error": "Unsupported preference field"}), 400

    if "theme" in prefs and prefs["theme"] not in {"light", "dark", "system"}:
        return jsonify({"error": "Invalid theme"}), 400
    if "notifications" in prefs and type(prefs["notifications"]) is not bool:
        return jsonify({"error": "notifications must be a boolean"}), 400
    if "language" in prefs:
        value = prefs["language"]
        if not isinstance(value, str) or not re.fullmatch(r"[a-z]{2}", value):
            return jsonify({"error": "Invalid language code"}), 400

    return jsonify({"loaded_preferences": prefs})


@app.route("/admin/users")
@admin_required
def admin_users():
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, username, role, email FROM users")
        rows = cur.fetchall()
    finally:
        conn.close()
    return jsonify({"users": rows})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
