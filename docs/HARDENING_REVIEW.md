# Follow-up Hardening Review — 29 November 2026

## Purpose

This is a second-pass review of the initial remediated CorpPortal application. It does not erase the original audit history. It documents issues discovered after the first remediation and the security controls added on the security-hardening branch.

## First-pass gaps discovered

1. **Predictable sample credentials:** the initializer inserted fixed passwords when environment variables were absent. The defaults were publicly visible and should not exist in a remediated demonstration app.
2. **CSRF not addressed:** cookie SameSite=Lax is useful defense-in-depth but does not replace request tokens for state-changing browser actions.
3. **Incomplete cookie hardening:** the session cookie did not set Secure, which is required for HTTPS deployments.
4. **Diagnostic target authorization missing:** parsing an IP address blocks malformed input and shell metacharacters, but a route that connects to any supplied IP can still be abused for server-side network probing.
5. **Preference validation incomplete:** filtering unknown keys while stringifying values does not validate expected types or allowed values.
6. **File containment could be stronger:** sanitizing a filename should be combined with an explicit canonical-path containment check.
7. **Regression tests were not reproducible:** the original script depended on a preinitialized local database and public demo passwords.

## Controls added

- App startup requires FLASK_SECRET_KEY with at least 32 characters; no random-per-process fallback is used.
- Database initialization creates schema only and no default users.
- The first administrator is created interactively, with hidden password entry and a minimum length of 14 characters.
- Session cookies default to Secure, HttpOnly and SameSite=Lax.
- Flask-WTF CSRFProtect validates state-changing methods.
- Login and logout forms include CSRF tokens; preferences are POST-only and CSRF-protected.
- Ping accepts only allowlisted IP literals. The default is loopback-only (127.0.0.1 and ::1).
- Preference imports validate JSON object type, known keys, and field-specific types/values.
- Downloads require a safe basename and canonical path containment within reports.
- Tests use temporary databases and test-only fixtures.
- GitHub Actions runs unittest discovery and Bandit on the hardened app.

## Local setup

PowerShell:

~~~powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

python remediated_app\init_db.py
python remediated_app\init_db.py --create-admin

$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:APP_ENV = "development"
python remediated_app\app.py
~~~

Run verification:

~~~powershell
python -m unittest discover -s tests -v
bandit -r remediated_app -ll -ii
~~~

The development server binds to loopback. Setting APP_ENV=development is an explicit local-only override that disables Secure cookies so an HTTP localhost session can work. Unset APP_ENV or set it to production for deployment; Secure cookies are enabled by default and production must use HTTPS. Do not use the development override in production.

## Residual risks / scope limits

- No MFA, password-reset workflow, account lockout/rate limiting, or user lifecycle controls.
- No centralized audit logging or alerting.
- No managed secrets backend or documented production deployment pipeline.
- No formal database migration framework.
- No full browser automation or independent penetration test.
- The diagnostic route is a constrained TCP reachability check, not a full ping utility.
- The vulnerable_app remains intentionally exploitable and must stay isolated.
- The GitHub Actions result is the evidence that the updated suite ran. Do not claim tests pass before that result exists.

## Evidence policy

Record actual CI results, test counts, Bandit output and screenshots only after executing the workflow. Do not copy the old 10/10 result forward as evidence for this different test suite.


## Verified CI result — 29 November 2026

GitHub Actions run for the branch revision after the local-development cookie configuration completed successfully:

- Security regression suite: **27 tests ran; all 27 passed**.
- Bandit on remediated_app: **0 findings** across **287 lines of code**.
- Suppressions: **0 #nosec lines** and **0 explicitly disabled findings**.
- GitHub Actions job: all steps completed successfully.

This verifies the defined test suite and the Bandit profile used by the workflow. It does not prove absence of all vulnerabilities or production readiness. See the run linked from the repository Actions tab.

## Existing local database migration warning

The previous version may have created `remediated_app/portal.db` with public demo accounts/passwords. The new initializer intentionally does not delete or silently rewrite existing user records. For a disposable lab, stop the application, back up then remove the old database, and rerun schema initialization before creating a fresh administrator. If data must be retained, migrate/reset all previous account credentials through a controlled process before using the hardened code. Do not assume updating the Python source automatically changes users already stored in SQLite.
