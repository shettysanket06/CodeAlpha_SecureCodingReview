import base64
import hashlib
import os
import pickle
import sqlite3
import subprocess
from flask import Flask, request, render_template_string, send_file, session, redirect, url_for

app = Flask(__name__)

# VULN 1: Hardcoded secret key (CWE-798)
app.secret_key = "super_secret_hardcoded_key_2026"

DB_PATH = os.path.join(os.path.dirname(__file__), "portal.db")
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

with open(os.path.join(REPORTS_DIR, "welcome.txt"), "w", encoding="utf-8") as f:
    f.write("CorpPortal Q4 Internal Notice - Authorized Personnel Only.\n")


def get_db():
    return sqlite3.connect(DB_PATH)


@app.route("/")
def index():
    # VULN 2: Reflected XSS via unescaped template string (CWE-79)
    msg = request.args.get("msg", "Welcome to CorpPortal")
    template = f"""
    <h2>CorpPortal Employee & IT Portal</h2>
    <p>{msg}</p>
    <ul>
      <li><a href="/login">Login</a></li>
      <li><a href="/search?q=sanket">Search Users</a></li>
      <li><a href="/ping?host=127.0.0.1">IT Network Ping</a></li>
      <li><a href="/download?file=welcome.txt">Download Notice</a></li>
      <li><a href="/admin/users">Admin User Export</a></li>
    </ul>
    """
    return render_template_string(template)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # VULN 3: Weak password hashing with unsalted MD5 (CWE-327 / CWE-916)
        pw_hash = hashlib.md5(password.encode()).hexdigest()

        # VULN 4: SQL Injection via string formatting (CWE-89)
        conn = get_db()
        cur = conn.cursor()
        query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
        cur.execute(query)
        user = cur.fetchone()
        conn.close()

        if user:
            session["user"] = user[1]
            session["role"] = user[2]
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
def search():
    q = request.args.get("q", "")
    conn = get_db()
    cur = conn.cursor()
    # VULN 4b: Second SQL Injection vector in search endpoint (CWE-89)
    query = "SELECT username, role, email FROM users WHERE username LIKE '%" + q + "%'"
    cur.execute(query)
    rows = cur.fetchall()
    conn.close()
    return {"query": q, "results": rows}


@app.route("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    # VULN 5: OS Command Injection via shell=True (CWE-78)
    cmd = f"ping -n 1 {host}"
    output = subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.STDOUT)
    return f"<pre>{output}</pre>"


@app.route("/download")
def download_file():
    filename = request.args.get("file", "welcome.txt")
    # VULN 6: Path Traversal via unsanitized path join (CWE-22)
    file_path = os.path.join(REPORTS_DIR, filename)
    return send_file(file_path)


@app.route("/import_prefs", methods=["POST"])
def import_prefs():
    raw_b64 = request.form.get("data", "")
    # VULN 7: Insecure Deserialization using pickle.loads (CWE-502)
    prefs = pickle.loads(base64.b64decode(raw_b64))
    return {"loaded_preferences": str(prefs)}


@app.route("/admin/users")
def admin_users():
    # VULN 8: Broken Access Control - missing authentication and admin role check (CWE-862)
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, role, email, password_hash FROM users")
    rows = cur.fetchall()
    conn.close()
    return {"users": rows}


if __name__ == "__main__":
    # VULN 9: Flask debug mode enabled and bound to all interfaces (CWE-489 / CWE-215)
    app.run(host="0.0.0.0", port=5000, debug=True)
