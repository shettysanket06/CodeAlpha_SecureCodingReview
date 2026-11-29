

> **Second-pass review note — 29 November 2026:** This report's original implementation-specific remediation details and ten-check result describe the first remediation version reviewed on 24–26 November. They are retained as a historical record and must not be read as verified statements about the current branch. The follow-up review found additional gaps in that first pass: predictable default seed passwords, no CSRF protection, no Secure session-cookie flag, and a diagnostic endpoint that accepted any syntactically valid IP address. The security-hardening branch changes these areas and replaces the original test script with an isolated regression suite. **The new suite and new Bandit scan remain unverified until CI completes.** The current branch is an educational hardening exercise, not a production certification.

## Second-pass issues addressed in the security-hardening branch

| Issue in first remediation | Follow-up control |
|---|---|
| Known default seed passwords | Schema-only initializer; interactive administrator provisioning; no automatic users |
| Missing Secure cookie attribute | Secure, HttpOnly and SameSite=Lax cookie defaults |
| No CSRF validation on state-changing requests | Flask-WTF global CSRF protection, including login/logout/preference import |
| IP validation without destination authorization | Explicit IP allowlist, loopback-only by default |
| Loose preference value handling | Allowed keys, exact types, constrained theme/language values |
| Basic filename sanitization only | Filename must be a safe basename; canonical path must stay under reports directory |
| Original script depended on local seed accounts | Temporary per-test SQLite databases and explicit test fixtures |

See [HARDENING_REVIEW.md](HARDENING_REVIEW.md) for the setup and residual-risk notes. The rest of this document is the historical first-pass report; rerun tests and scans before updating status claims.

﻿# Security Code Review Report — CorpPortal Web Application

**Project:** CodeAlpha Cybersecurity Internship — Task 3 (Secure Coding Review)  
**Target Application:** CorpPortal Employee & IT Diagnostics Portal (`vulnerable_app/`)  
**Technology Stack:** Python 3.11.9, Flask 3.1.3, SQLite3  
**Review Period:** 24–26 November 2026  
**Reviewer:** Sanket Shetty (`shettysanket06`)  
**Tools Used:** Bandit `1.9.4` (SAST), Manual Line-by-Line OWASP Top 10 / CWE Review, Controlled Localhost PoC Testing, Automated Flask Security Test Suite  

---

## 1. Executive Summary

A combined static analysis (SAST) and manual source-code review was conducted on **CorpPortal**, a Python/Flask internal employee and IT diagnostics web application. The baseline review identified **10 distinct security findings (`V-01`–`V-10`)**, including **3 Critical** and **5 High** severity vulnerabilities spanning SQL Injection, OS Command Injection, Insecure Deserialization, Reflected XSS/SSTI, Path Traversal, Weak Cryptography, Broken Access Control, and Debug Mode Exposure.

Following the audit, all 10 findings were remediated in a hardened version of the application (`remediated_app/`). Post-remediation validation confirmed:
- **Bandit SAST alerts reduced from 13 to 0** (with `0` `#nosec` suppressions).
- **10/10 automated security regression tests passing** (`tests/security_verification.py`), verifying that all previously exploitable payloads are blocked or safely escaped while legitimate functionality remains intact.

---

## 2. Audit Methodology

1. **Automated Static Analysis (SAST):** Executed `bandit -r vulnerable_app` (`Bandit 1.9.4`) and archived text and JSON outputs (`scan_results/bandit_before.txt`, `bandit_before.json`).
2. **Manual Line-by-Line Inspection:** Audited every Flask route, SQL query, file-handling call, template render, authentication check, and configuration setting against OWASP Top 10 (2021) and CWE standards (`docs/MANUAL_AUDIT_CHECKLIST.md`).
3. **Controlled Localhost PoC Verification:** Verified exploitability strictly on `127.0.0.1:5000` using `curl.exe` to establish real-world impact before remediation.
4. **Remediation & Verification:** Implemented defense-in-depth fixes in `remediated_app/`, re-ran Bandit (`scan_results/bandit_after.*`), and validated every fix with `tests/security_verification.py`.

---

## 3. Before vs. After SAST Metrics (`Bandit 1.9.4`)

| Metric | Baseline (`vulnerable_app/`) | Remediated (`remediated_app/`) | Change |
| :--- | :---: | :---: | :---: |
| **Lines of Code Scanned** | 123 | 186 | +63 (security controls) |
| **Total Bandit Issues** | **13** | **0** | **-100%** |
| **High Severity** | 6 | 0 | -6 |
| **Medium Severity** | 4 | 0 | -4 |
| **Low Severity** | 3 | 0 | -3 |
| **Suppressed Lines (`#nosec`)** | 0 | 0 | No bypasses used |

### SAST Blind Spots Caught by Manual Review
Bandit accurately flagged syntactic and library-level risks (`subprocess` with `shell=True`, `pickle.loads`, MD5, `debug=True`, `0.0.0.0`, hardcoded secret, and string-built SQL). However, **4 significant security gaps were missed by SAST and detected only through manual inspection**:
- `V-02` Reflected XSS & SSTI (`render_template_string` with f-string interpolation)
- `V-06` Path Traversal (`os.path.join` + `send_file`)
- `V-08` Broken Access Control & MD5 Hash Exposure (`/admin/users`)
- `V-10` Missing HTTP Security Headers & Session Cookie Flags

---

## 4. Summary Risk Matrix

| ID | Vulnerability | Location | OWASP Top 10 (2021) | CWE | Severity | Status |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| **V-01** | Hardcoded Flask `secret_key` | `app.py:12` | A02: Cryptographic Failures | CWE-798 | Medium | Remediated |
| **V-02** | Reflected XSS & SSTI | `app.py:28-41` | A03: Injection | CWE-79 / CWE-1336 | **High** | Remediated |
| **V-03** | Weak Unsalted MD5 Password Hashing | `app.py:51`, `init_db.py:20-22` | A02: Cryptographic Failures | CWE-327 / CWE-916 | **High** | Remediated |
| **V-04** | SQL Injection (Login & Search) | `app.py:56, 83` | A03: Injection | CWE-89 | **Critical** | Remediated |
| **V-05** | OS Command Injection (`shell=True`) | `app.py:94-95` | A03: Injection | CWE-78 | **Critical** | Remediated |
| **V-06** | Path Traversal (`send_file`) | `app.py:100-104` | A01: Broken Access Control | CWE-22 | **High** | Remediated |
| **V-07** | Insecure Deserialization (`pickle`) | `app.py:111` | A08: Integrity Failures | CWE-502 | **Critical** | Remediated |
| **V-08** | Broken Access Control & Hash Leak | `app.py:115-123` | A01: Broken Access Control | CWE-862 / CWE-200 | **High** | Remediated |
| **V-09** | Flask Debug Mode & `0.0.0.0` Bind | `app.py:128` | A05: Security Misconfiguration | CWE-489 / CWE-94 | **High** | Remediated |
| **V-10** | Missing Security Headers & Cookie Flags | App-wide | A05: Security Misconfiguration | CWE-693 | Low | Remediated |

---

## 5. Detailed Findings & Remediations

### V-01 — Hardcoded Flask Secret Key (Medium | CWE-798)
- **Vulnerable Code (`vulnerable_app/app.py:12`):**

~~~python
app.secret_key = "super_secret_hardcoded_key_2026"
~~~

- **Impact:** Anyone with source access (including via `V-06`) can forge valid Flask session cookies and impersonate any user or admin.
- **Remediation (`remediated_app/app.py`):**

~~~python
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
~~~

### V-02 — Reflected XSS & Server-Side Template Injection (High | CWE-79 / CWE-1336)
- **Vulnerable Code (`vulnerable_app/app.py:28-38`):**

~~~python
msg = request.args.get("msg", "Welcome to CorpPortal")
template = f"<h2>CorpPortal</h2><p>{msg}</p>..."
return render_template_string(template)
~~~

- **Local PoC Proof:** `GET /?msg={{7*7}}<script>alert(1)</script>` returned `<p>49<script>alert(1)</script></p>`, proving both Jinja2 expression execution (SSTI) and unescaped HTML injection (XSS).
- **Remediation (`remediated_app/app.py`):** Moved HTML to a static `INDEX_TEMPLATE` using `{{ msg }}` and passed `msg=msg` as a context variable so Jinja2 auto-escapes untrusted input. Verified in `tests/security_verification.py` (`49` absent; `&lt;script&gt;` escaped).

### V-03 — Weak Unsalted MD5 Password Hashing (High | CWE-327 / CWE-916)
- **Vulnerable Code (`vulnerable_app/app.py:51`, `init_db.py:20-22`):**

~~~python
pw_hash = hashlib.md5(password.encode()).hexdigest()
~~~

- **Impact:** Unsalted MD5 hashes are rapidly reversed using rainbow tables or GPU cracking once exposed (as seen via `V-08`).
- **Remediation (`remediated_app/init_db.py`, `app.py`):** Replaced MD5 with `werkzeug.security.generate_password_hash()` and `check_password_hash()` (salted scrypt/PBKDF2).

### V-04 — SQL Injection in Login & Search Endpoints (Critical | CWE-89)
- **Vulnerable Code (`vulnerable_app/app.py:56, 83`):**

~~~python
query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
cur.execute(query)
~~~

- **Local PoC Proof:** `POST /login` with `username=admin' --&password=wrong` bypassed password verification and returned `HTTP 302` (`/?msg=Logged+in+as+admin`) with a signed admin session cookie.
- **Remediation (`remediated_app/app.py`):** Converted both `/login` and `/search` to parameterized SQLite queries (`?` placeholders) and enforced `@login_required` on `/search`. Verified blocked (`HTTP 401`).

### V-05 — OS Command Injection via `subprocess(..., shell=True)` (Critical | CWE-78)
- **Vulnerable Code (`vulnerable_app/app.py:94-95`):**

~~~python
cmd = f"ping -n 1 {host}"
output = subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.STDOUT)
~~~

- **Local PoC Proof:** `GET /ping?host=127.0.0.1%26whoami` executed both `ping` and `whoami`, returning the host OS user identity.
- **Remediation (`remediated_app/app.py`):** Removed `subprocess` completely; enforced `@login_required`, validated input strictly with `ipaddress.ip_address(host)`, and performed a pure-Python TCP reachability check via `socket.create_connection()`. Verified blocked (`HTTP 400`).

### V-06 — Path Traversal in File Download (High | CWE-22)
- **Vulnerable Code (`vulnerable_app/app.py:101-103`):**

~~~python
file_path = os.path.join(REPORTS_DIR, filename)
return send_file(file_path)
~~~

- **Local PoC Proof:** `GET /download?file=..\app.py` returned the application source code including the hardcoded `app.secret_key`.
- **Remediation (`remediated_app/app.py`):** Enforced `@login_required`, sanitized filenames with `werkzeug.utils.secure_filename()`, verified file existence inside `REPORTS_DIR`, and served files via `send_from_directory(..., as_attachment=True)`. Verified blocked (`HTTP 404`).

### V-07 — Insecure Deserialization via `pickle.loads` (Critical | CWE-502)
- **Vulnerable Code (`vulnerable_app/app.py:111`):**

~~~python
prefs = pickle.loads(base64.b64decode(raw_b64))
~~~

- **Impact:** Deserializing attacker-controlled `pickle` payloads allows arbitrary Python execution via `__reduce__`.
- **Remediation (`remediated_app/app.py`):** Replaced `pickle` with `json.loads()`, enforced `@login_required`, validated that the payload is a JSON object (`dict`), and filtered keys against an explicit allowlist (`{"theme", "notifications", "language"}`). Verified non-JSON payloads rejected (`HTTP 400`).

### V-08 — Broken Access Control & Password Hash Disclosure (High | CWE-862 / CWE-200)
- **Vulnerable Code (`vulnerable_app/app.py:115-123`):**

~~~python
@app.route("/admin/users")
def admin_users():
    cur.execute("SELECT id, username, role, email, password_hash FROM users")
~~~

- **Local PoC Proof:** Unauthenticated `GET /admin/users` returned `HTTP 200` with all user records and MD5 hashes.
- **Remediation (`remediated_app/app.py`):** Added `@admin_required` RBAC decorator (`401` if unauthenticated, `403` if non-admin) and excluded `password_hash` from the SQL `SELECT` query.

### V-09 — Flask Debug Mode & Wildcard Interface Binding (High | CWE-489 / CWE-94 / CWE-605)
- **Vulnerable Code (`vulnerable_app/app.py:128`):**

~~~python
app.run(host="0.0.0.0", port=5000, debug=True)
~~~

- **Local PoC Proof:** Startup exposed the interactive Werkzeug debugger (`Debug mode: on`) on all network interfaces (`0.0.0.0`).
- **Remediation (`remediated_app/app.py`):** Disabled debug mode (`debug=False`) and bound to loopback (`127.0.0.1`).

### V-10 — Missing Security Headers & Session Cookie Hardening (Low | CWE-693)
- **Impact:** Missing `HttpOnly`/`SameSite` flags and browser security headers weaken defense-in-depth against clickjacking, MIME sniffing, and CSRF.
- **Remediation (`remediated_app/app.py`):** Enabled `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = "Lax"`, and added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Content-Security-Policy: default-src 'self'` via `@app.after_request`.

---

## 6. Verification Summary (`tests/security_verification.py`)

All 10 automated security checks passed against `remediated_app/`:
1. Unauthenticated `/admin/users` blocked (`HTTP 401`)
2. SQLi login bypass (`admin' --`) blocked (`HTTP 401`)
3. Reflected XSS & SSTI neutralized (expression not evaluated; `<script>` escaped)
4. Security headers (`X-Frame-Options`, `X-Content-Type-Options`, `CSP`) verified
5. Valid salted-hash login (`sanket`) succeeds (`HTTP 302`)
6. Non-admin access to `/admin/users` blocked (`HTTP 403`)
7. OS Command Injection (`127.0.0.1&whoami`) blocked (`HTTP 400`)
8. Path Traversal (`..\app.py`) blocked (`HTTP 404`)
9. Untrusted `pickle` payload rejected (`HTTP 400`)
10. Authenticated admin export succeeds (`HTTP 200`) with 4 fields per user (no `password_hash`)


## Current follow-up verification outcome — 29 November 2026

The security-hardening branch CI completed successfully after the application, database initializer, regression tests, and local-development configuration updates. The run executed **27/27 passing unittest cases** and Bandit reported **0 findings across 287 lines** in remediated_app, with **0 #nosec suppressions**. This outcome supersedes the warning above for that tested branch revision. It does not supersede the stated residual risks, and it is not a production security certification.
