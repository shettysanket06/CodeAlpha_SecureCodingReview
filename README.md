# Secure Coding Review — CorpPortal Web Application

A Python 3.11 / Flask / SQLite training project demonstrating SAST, manual OWASP/CWE review, controlled localhost PoCs, remediation, and security regression testing.

## Project scope

The original audit documented ten finding groups (V-01–V-10) in a deliberately vulnerable training application and retained baseline Bandit results (13 alerts: 6 High, 4 Medium, 3 Low). The initial remediation pass archived a zero-finding Bandit result, but a second review identified weaknesses in the first hardened version. Those issues are being corrected on the security-hardening branch.

## Follow-up hardening in this branch

- Application startup fails unless FLASK_SECRET_KEY is externally configured with at least 32 characters.
- Database initialization creates schema only; it does not create accounts with predictable passwords.
- Initial administrator creation uses hidden interactive password entry.
- Secure, HttpOnly and SameSite=Lax session-cookie settings are enabled.
- Flask-WTF CSRF protection covers state-changing HTTP methods.
- Network diagnostics are restricted to an explicit IP allowlist (loopback only by default).
- Download paths are constrained to safe filenames within the reports directory.
- Preference imports validate JSON structure, allowed keys, and value types.
- Automated tests use temporary databases and dedicated test-only credentials.
- GitHub Actions runs the regression suite and a Bandit scan.

**Verification status:** Do not treat the new tests as passing until the security-hardening CI workflow completes successfully. A Bandit result is not proof that the application is secure.

## Repository layout

~~~text
CodeAlpha_SecureCodingReview/
├── vulnerable_app/       # Intentionally vulnerable; localhost-only lab target
├── remediated_app/       # Hardened app and schema/admin initializer
├── tests/                # Isolated security regression tests
├── scan_results/         # Archived original before/after Bandit outputs
├── docs/                 # Audit report, checklist, guidelines, work log
├── .github/workflows/    # Security verification CI
└── requirements.txt
~~~

## Install (PowerShell)

~~~powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
~~~

## Initialize the hardened application

The initializer creates an empty schema. It does not add a default admin, analyst, or staff password.

> **Existing database warning:** If you ran the earlier version, your local `remediated_app/portal.db` may still contain the old demo accounts and their published default passwords. The new initializer does not delete or rewrite existing users. For a disposable lab, stop the app, back up then remove that old database, and rerun initialization before creating a new admin. If the database contains data you need, do not delete it; migrate/reset every old account password through a controlled process first.

~~~powershell
python remediated_app\init_db.py
python remediated_app\init_db.py --create-admin
~~~

The second command prompts for an administrator username, email, and password. The password is hidden while typing. Additional accounts must be provisioned deliberately using the reviewed create_user function or a suitable account-management process.

Generate a fresh secret for your local session:

~~~powershell
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:APP_ENV = "development"
python remediated_app\app.py
~~~

The development server binds to 127.0.0.1:5000. APP_ENV=development is an explicit local-only mode that disables the Secure cookie flag so sessions work over the local HTTP dev server. Unset APP_ENV or set it to production when deploying; Secure cookies are then enabled and require HTTPS. Never disable Secure in production.

The database and report directory may be overridden through CORP_DB_PATH and CORP_REPORTS_DIR. Additional diagnostic IP addresses must be explicitly configured with PING_ALLOWED_IPS; default destinations are 127.0.0.1 and ::1.

## Run tests and SAST

~~~powershell
python -m unittest discover -s tests -v
bandit -r vulnerable_app
bandit -r remediated_app -ll -ii
~~~

## Safety boundary

vulnerable_app/ is intentionally insecure. Run it only in an isolated local lab; never deploy it to a public or shared network.

## Remaining limitations

This is an educational exercise, not a production-ready application or security certification. MFA, rate limiting/account lockout, password recovery, centralized audit logging, deployment secrets management, formal database migrations, production TLS/proxy validation, and comprehensive browser-based testing are outside the current scope. Review docs/HARDENING_REVIEW.md for the follow-up changes and residual risks.

## Author

**Sanket Shetty** (shettysanket06)  
CodeAlpha Cybersecurity Internship — November 2026
