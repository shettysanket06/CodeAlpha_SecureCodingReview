import ipaddress
import json
import os
import secrets
import socket
import sqlite3
from functools import wraps
from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template_string,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)

# FIX V-01 & V-10: Environment-loaded secret key + hardened session cookies
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

DB_PATH = os.path.join(os.path.dirname(__file__), "portal.db")
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

with open(os.path.join(REPORTS_DIR, "welcome.txt"), "w", encoding="utf-8") as f:
    f.write("CorpPortal Q4 Internal Notice - Authorized Personnel Only.\n")

INDEX_TEMPLATE = """
<h2>CorpPortal Employee &amp; IT Portal (Hardened)</h2>
<p>{{ msg }}</p>
<ul>
  <li><a href="/login">Login</a></li>
  <li><a href="/search?q=sanket">Search Users</a></li>
  <li><a href="/ping?host=127.0.0.1">IT Network Check</a></li>
  <li><a href="/download?file=welcome.txt">Download Notice</a></li>
  <li><a href="/admin/users">Admin User Export</a></li>
</ul>
"""


def get_db():
    return sqlite3.connect(DB_PATH)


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
    # FIX V-10: Standard browser defense-in-depth headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response


@app.route("/")
def index():
    # FIX V-02: Pass user input as template variable so Jinja2 auto-escapes HTML & blocks SSTI
    msg = request.args.get("msg", "Welcome to CorpPortal")
    return render_template_string(INDEX_TEMPLATE, msg=msg)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # FIX V-03 & V-04: Parameterized SQL + salted password hash verification
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        )
        user = cur.fetchone()
        conn.close()

        if user and check_password_hash(user[2], password):
            session.clear()
            session["user"] = user[1]
            session["role"] = user[3]
            return redirect(url_for("index", msg=f"Logged in as {user[1]}"))
        return "Invalid credentials", 401

    return """
    <h3>Login</h3>
    <form method="POST">
      Username: <input name="username"><br>
      Password: <input name="password" type="password"><br>
      <button type="submit">Login</button>
    </form>
    """


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()
    conn = get_db()
    cur = conn.cursor()
    # FIX V-04b: Parameterized LIKE query
    cur.execute(
        "SELECT username, role, email FROM users WHERE username LIKE ?",
        (f"%{q}%",),
    )
    rows = cur.fetchall()
    conn.close()
    return jsonify({"query": q, "results": rows})


@app.route("/ping")
@login_required
def ping_host():
    host = request.args.get("host", "127.0.0.1").strip()
    # FIX V-05: Eliminate shell execution; validate IP and use pure-Python TCP socket check
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return jsonify({"error": "Invalid IP address"}), 400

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
    # FIX V-06: Sanitize filename and restrict reads to REPORTS_DIR
    safe_name = secure_filename(filename)
    if not safe_name or not os.path.isfile(os.path.join(REPORTS_DIR, safe_name)):
        abort(404)
    return send_from_directory(REPORTS_DIR, safe_name, as_attachment=True)


@app.route("/import_prefs", methods=["POST"])
@login_required
def import_prefs():
    # FIX V-07: Replace pickle deserialization with safe JSON parsing + allowlist
    raw_json = request.form.get("data", "{}")
    try:
        prefs = json.loads(raw_json)
    except json.JSONDecodeError:
        return jsonify({"error": "Invalid JSON payload"}), 400

    if not isinstance(prefs, dict):
        return jsonify({"error": "Preferences must be a JSON object"}), 400

    allowed_keys = {"theme", "notifications", "language"}
    sanitized = {k: str(v) for k, v in prefs.items() if k in allowed_keys}
    return jsonify({"loaded_preferences": sanitized})


@app.route("/admin/users")
@admin_required
def admin_users():
    # FIX V-08: Enforce admin RBAC and omit password_hash from response
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, role, email FROM users")
    rows = cur.fetchall()
    conn.close()
    return jsonify({"users": rows})


if __name__ == "__main__":
    # FIX V-09: Disable debug mode and bind to loopback interface only
    app.run(host="127.0.0.1", port=5000, debug=False)
