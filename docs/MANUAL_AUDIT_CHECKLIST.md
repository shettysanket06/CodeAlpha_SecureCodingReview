# Manual Code Review Checklist & OWASP/CWE Mapping

**Target Application:** CorpPortal (`vulnerable_app/app.py`, `vulnerable_app/init_db.py`)  
**Language / Framework:** Python 3.11.9, Flask 3.1.3, SQLite3  
**Audit Date:** 24 November 2026  
**Reviewer:** Sanket Shetty  
**Methodology:** Combined SAST (`Bandit 1.9.4`) + Manual Line-by-Line Code Inspection  

---

## 1. SAST vs. Manual Inspection Coverage Summary

- **Automated SAST (`Bandit 1.9.4`):** Flagged **13 total issues** (6 High, 4 Medium, 3 Low) across 123 lines of code (`scan_results/bandit_before.txt`).
- **Manual Line-by-Line Review:** Confirmed all 6 Bandit vulnerability classes as true positives and uncovered **4 additional security gaps** that Bandit did not detect:
  1. Reflected XSS & Server-Side Template Injection (SSTI) on `/`
  2. Arbitrary File Read via Path Traversal on `/download`
  3. Broken Access Control & Password Hash Disclosure on `/admin/users` (plus missing auth on `/search`, `/ping`, `/download`, `/import_prefs`)
  4. Missing HTTP Security Headers & Hardened Session Cookie Flags

---

## 2. Master Vulnerability Matrix

| ID | Vulnerability | File & Line(s) | OWASP Top 10 (2021) | CWE | Severity | Detected By |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **V-01** | Hardcoded Flask `secret_key` | `app.py:12` | A02: Cryptographic Failures | CWE-798 / CWE-259 | Medium | Bandit (`B105`) + Manual |
| **V-02** | Reflected XSS & SSTI via `render_template_string` f-string | `app.py:28-41` | A03: Injection | CWE-79 / CWE-1336 | **High** | **Manual Only** |
| **V-03** | Weak Unsalted MD5 Password Hashing | `app.py:51`, `init_db.py:20-22` | A02: Cryptographic Failures | CWE-327 / CWE-916 | **High** | Bandit (`B324`) + Manual |
| **V-04** | SQL Injection (Login Bypass & Search Dump) | `app.py:56`, `app.py:83` | A03: Injection | CWE-89 | **Critical** | Bandit (`B608`) + Manual |
| **V-05** | OS Command Injection (`subprocess` + `shell=True`) | `app.py:94-95` | A03: Injection | CWE-78 | **Critical** | Bandit (`B602`, `B404`) + Manual |
| **V-06** | Path Traversal (`os.path.join` + `send_file`) | `app.py:100-104` | A01: Broken Access Control | CWE-22 | **High** | **Manual Only** |
| **V-07** | Insecure Deserialization (`pickle.loads`) | `app.py:111` | A08: Software & Data Integrity Failures | CWE-502 | **Critical** | Bandit (`B301`, `B403`) + Manual |
| **V-08** | Broken Access Control & Hash Leak (`/admin/users`) | `app.py:115-123` | A01: Broken Access Control | CWE-862 / CWE-200 | **High** | **Manual Only** |
| **V-09** | Flask Debug Mode Enabled & `0.0.0.0` Bind | `app.py:128` | A05: Security Misconfiguration | CWE-489 / CWE-94 / CWE-605 | **High** | Bandit (`B201`, `B104`) + Manual |
| **V-10** | Missing Security Headers & Cookie Hardening | `app.py` (App-wide) | A05: Security Misconfiguration | CWE-693 | Low | **Manual Only** |

---

## 3. Route-by-Route Manual Inspection Notes

### Route `/` — `index()` (`app.py:26-41`)
- **Sink:** `render_template_string(template)` where `msg` is interpolated using a Python f-string (`<p>{msg}</p>`).
- **Risk:** Bypasses Jinja2 auto-escaping, allowing both arbitrary JavaScript execution (Reflected XSS) and Jinja2 expression evaluation (SSTI, e.g., `{{7*7}}` or RCE).
- **Planned Fix:** Use a static template string with `{{ msg }}` and pass `msg=msg` as a template variable.

### Route `/login` — `login()` (`app.py:44-73`)
- **Sinks:** `hashlib.md5(...)` (line 51) and `cur.execute(f"... username = '{username}' ...")` (line 56).
- **Risk:** Unsalted MD5 hashes are trivially cracked via rainbow tables/GPUs; string-formatted SQL enables authentication bypass (`admin' --`).
- **Planned Fix:** Replace MD5 with `werkzeug.security.generate_password_hash` / `check_password_hash` (salted scrypt/PBKDF2) and use parameterized queries (`?`).

### Route `/search` — `search()` (`app.py:76-87`)
- **Sink:** String concatenation in `LIKE '%" + q + "%'` (line 83) + no authentication check.
- **Risk:** Unauthenticated SQL injection allowing full database extraction via `UNION SELECT`.
- **Planned Fix:** Enforce `@login_required` and pass `(f"%{q}%",)` as a parameterized query argument.

### Route `/ping` — `ping_host()` (`app.py:90-96`)
- **Sink:** `subprocess.check_output(f"ping -n 1 {host}", shell=True)` (lines 94–95) + no authentication check.
- **Risk:** Shell metacharacters (`&`, `|`, `&&`) allow arbitrary OS command execution as the Flask process user.
- **Planned Fix:** Remove `subprocess` entirely; enforce `@login_required`, validate input with `ipaddress.ip_address()`, and use pure-Python `socket.create_connection()`.

### Route `/download` — `download_file()` (`app.py:99-104`)
- **Sink:** `os.path.join(REPORTS_DIR, filename)` passed directly to `send_file()` (lines 102–103) + no authentication check.
- **Risk:** Relative traversal (`../app.py` or `../portal.db`) lets any user download source code or the SQLite database.
- **Planned Fix:** Enforce `@login_required`, sanitize with `werkzeug.utils.secure_filename()`, verify file existence inside `REPORTS_DIR`, and serve via `send_from_directory(..., as_attachment=True)`.

### Route `/import_prefs` — `import_prefs()` (`app.py:107-112`)
- **Sink:** `pickle.loads(base64.b64decode(raw_b64))` (line 111) + no authentication check.
- **Risk:** Deserializing untrusted `pickle` streams leads directly to Remote Code Execution via `__reduce__`.
- **Planned Fix:** Replace `pickle` with `json.loads()`, enforce `@login_required`, validate type (`dict`), and filter keys against an explicit allowlist.

### Route `/admin/users` — `admin_users()` (`app.py:115-123`)
- **Flaw:** Zero authentication or role verification; SQL query returns `password_hash` column to anyone hitting the endpoint.
- **Risk:** Complete exposure of all user accounts, emails, roles, and crackable MD5 hashes.
- **Planned Fix:** Enforce `@admin_required` (`session.get("role") == "admin"`) and remove `password_hash` from the `SELECT` query.

### Configuration & Startup (`app.py:12, 127-128`)
- **Flaws:** Hardcoded `app.secret_key` (allows session cookie forgery), `debug=True` (exposes interactive Werkzeug debugger), `host="0.0.0.0"` (exposes dev server to LAN), and missing `HttpOnly`/`SameSite` + security response headers.
- **Planned Fix:** Load `FLASK_SECRET_KEY` from environment with `secrets.token_hex(32)` fallback, set `SESSION_COOKIE_HTTPONLY=True` and `SESSION_COOKIE_SAMESITE="Lax"`, add `CSP`/`X-Frame-Options`/`X-Content-Type-Options` via `@app.after_request`, and bind to `127.0.0.1` with `debug=False`.


## 4. Second-pass review — 29 November 2026

The first remediated version was re-reviewed and the following additional risks were recorded:

| Check | Required control | Current branch change | Status evidence |
|---|---|---|---|
| Application secret | No random-per-restart or predictable fallback; require external key | Requires FLASK_SECRET_KEY with 32+ characters | Startup guard in remediated_app/app.py |
| Seed credentials | No public/default passwords | Schema-only init; interactive admin creation | remediated_app/init_db.py |
| CSRF | Token on state-changing browser requests | Flask-WTF CSRFProtect; login/logout forms include tokens | tests/security_verification.py |
| Cookie transport | Secure, HttpOnly, SameSite | All enabled in app config | Test checks Set-Cookie |
| Diagnostic destinations | Authorize destinations, not just parse IP syntax | PING_ALLOWED_IPS, loopback by default | Allowlist tests |
| Preferences | Validate types and allowed values | Strict theme, boolean and language checks | Positive/negative import tests |
| File download | Prevent traversal and path escape | Safe basename plus realpath/commonpath check | Traversal and legitimate-download tests |
| Test reproducibility | No dependency on checked-in DB or public sample passwords | Temporary DB and test fixture accounts | unittest suite |

The updated suite and SAST command must pass in GitHub Actions before the second-pass checklist is marked verified. The archived 10/10 result refers to the previous test script and is not evidence for the new test suite.

## 5. Residual risk

Rate limiting/account lockout, MFA, password recovery, centralized audit logging, production secrets management, database migrations, and full browser-based testing remain out of scope. The diagnostic endpoint is intentionally limited and the vulnerable baseline must remain isolated.
