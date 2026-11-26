# Secure Coding Review — CorpPortal Web Application (CodeAlpha Task 3)

A complete static analysis (SAST), manual OWASP Top 10 / CWE code audit, controlled localhost PoC verification, and full remediation of a Python/Flask + SQLite internal web application (**CorpPortal**).

## Audit Highlights

| Metric | Before (`vulnerable_app/`) | After (`remediated_app/`) |
| :--- | :---: | :---: |
| **Bandit SAST Issues (`1.9.4`)** | 13 (6 High, 4 Medium, 3 Low) | **0** (`0` `#nosec` suppressions) |
| **Total Vulnerabilities (`V-01`–`V-10`)** | 10 (3 Critical, 5 High, 1 Medium, 1 Low) | **0** (All remediated) |
| **SAST Blind Spots Caught Manually** | 4 (XSS/SSTI, Path Traversal, Broken Access Control, Security Headers) | Verified & patched |
| **Automated Security Verification** | Vulnerable across all 5 tested PoCs | **10/10 tests passing** |

## Vulnerabilities Identified & Remediated

| ID | Vulnerability | OWASP Top 10 (2021) | CWE | Detection Method | Fix Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **V-01** | Hardcoded Flask `secret_key` | A02: Cryptographic Failures | CWE-798 | Bandit (`B105`) + Manual | Load `FLASK_SECRET_KEY` from env / `secrets.token_hex(32)` |
| **V-02** | Reflected XSS & SSTI (`render_template_string` f-string) | A03: Injection | CWE-79 / CWE-1336 | **Manual Only** | Static template with `{{ msg }}` Jinja2 auto-escaping |
| **V-03** | Weak Unsalted MD5 Password Hashing | A02: Cryptographic Failures | CWE-327 / CWE-916 | Bandit (`B324`) + Manual | Salted hashing via `werkzeug.security` |
| **V-04** | SQL Injection (`/login` & `/search`) | A03: Injection | CWE-89 | Bandit (`B608`) + Manual | Parameterized SQLite queries (`?`) + `@login_required` |
| **V-05** | OS Command Injection (`shell=True`) | A03: Injection | CWE-78 | Bandit (`B602`, `B404`) + Manual | Removed `subprocess`; `ipaddress` validation + TCP `socket` check |
| **V-06** | Path Traversal (`/download`) | A01: Broken Access Control | CWE-22 | **Manual Only** | `secure_filename()` + `send_from_directory()` + `@login_required` |
| **V-07** | Insecure Deserialization (`pickle.loads`) | A08: Integrity Failures | CWE-502 | Bandit (`B301`, `B403`) + Manual | Replaced `pickle` with `json.loads()` + key allowlist |
| **V-08** | Broken Access Control & Hash Leak (`/admin/users`) | A01: Broken Access Control | CWE-862 / CWE-200 | **Manual Only** | `@admin_required` RBAC + omitted `password_hash` from query |
| **V-09** | Flask `debug=True` & `0.0.0.0` Bind | A05: Security Misconfiguration | CWE-489 / CWE-94 | Bandit (`B201`, `B104`) + Manual | `debug=False`, bound to `127.0.0.1` |
| **V-10** | Missing Security Headers & Cookie Flags | A05: Security Misconfiguration | CWE-693 | **Manual Only** | `HttpOnly`, `SameSite=Lax`, `CSP`, `X-Frame-Options`, `nosniff` |

## Repository Structure

~~~text
CodeAlpha_SecureCodingReview/
├── vulnerable_app/
│   ├── app.py                        # Baseline vulnerable Flask application
│   └── init_db.py                    # Baseline SQLite seeder (unsalted MD5)
├── remediated_app/
│   ├── app.py                        # Hardened Flask application (0 Bandit alerts)
│   └── init_db.py                    # Hardened SQLite seeder (salted hashing)
├── scan_results/
│   ├── bandit_before.txt / .json     # Baseline SAST scan (13 issues)
│   └── bandit_after.txt / .json      # Post-fix SAST scan (0 issues)
├── tests/
│   └── security_verification.py      # 10 automated security regression tests
├── docs/
│   ├── MANUAL_AUDIT_CHECKLIST.md     # Route-by-route manual review & CWE mapping
│   ├── SECURITY_REVIEW_REPORT.md     # Full audit report with before/after diffs
│   ├── SECURE_CODING_GUIDELINES.md   # Reusable Python/Flask hardening guide
│   └── DAILY_LOG.md                  # 3-day development log
├── assets/
│   └── screenshots/                  # Before/after Bandit & PoC verification captures
├── requirements.txt
└── README.md
~~~

## Reproducing the Audit & Verification

~~~powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 1. Initialize databases
python vulnerable_app\init_db.py
python remediated_app\init_db.py

# 2. Compare Bandit SAST results
bandit -r vulnerable_app
bandit -r remediated_app

# 3. Run automated security verification suite (10/10 checks)
python tests\security_verification.py
~~~

> **Safety Note:** `vulnerable_app/` is provided strictly for educational auditing in an isolated local environment (`127.0.0.1`). Do not deploy it to any public or shared network.

## Author

**Sanket Shetty** (`shettysanket06`)  
CodeAlpha Cybersecurity Internship — November 2026
