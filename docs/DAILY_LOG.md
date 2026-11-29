# Daily Development Log — Secure Coding Review

## Day 1 — 24 November 2026

**Project:** CodeAlpha Task 3 — Secure Coding Review  
**Start time:** [Insert start time]  
**End time:** [Insert end time]  
**Break duration:** [Insert break duration]  
**Actual focused working hours:** [Insert focused hours]  

### Objectives
- Initialize the `CodeAlpha_SecureCodingReview` workspace, Python virtual environment, and Git repository.
- Build a realistic Python (Flask + SQLite) target application (`vulnerable_app/`) containing common OWASP Top 10 flaws.
- Run an automated SAST baseline scan using Bandit (`1.9.4`) and archive text and JSON outputs.
- Perform a manual line-by-line code review to catch logic, authorization, template, and path-handling vulnerabilities missed by SAST.

### Activities completed

| Task | Result |
|---|---|
| Workspace & Git setup | Completed — created folder structure, initialized `main` branch, configured local Git identity, installed `flask 3.1.3` and `bandit 1.9.4` in `venv`, added `.gitignore` and `requirements.txt` |
| Target application build (`vulnerable_app/`) | Completed — built `app.py` and `init_db.py` (CorpPortal Employee & IT Portal) and initialized `portal.db` |
| Automated SAST baseline (`Bandit 1.9.4`) | Completed — scanned 123 lines of code; saved `scan_results/bandit_before.txt` and `bandit_before.json` (**13 issues:** 6 High, 4 Medium, 3 Low) |
| Manual code review & OWASP/CWE mapping | Completed — documented all 10 findings (`V-01`–`V-10`) in `docs/MANUAL_AUDIT_CHECKLIST.md`, identifying 4 gaps missed by Bandit (Reflected XSS/SSTI, Path Traversal, Broken Access Control/Hash Leak, and missing security headers) |

### Problems encountered and resolutions
- **SAST coverage blind spots:** Automated Bandit scanning caught syntactic and library-level issues (`shell=True`, `pickle.loads`, MD5, `debug=True`, SQL string formatting) but missed context-dependent flaws (`render_template_string` f-string injection, `send_file` path traversal, and missing RBAC on `/admin/users`). Resolved by pairing SAST output with a route-by-route manual inspection matrix.

### Skills and knowledge developed
- Running and interpreting Bandit SAST reports (severity, confidence, CWE mapping, and rule IDs).
- Performing structured manual source-code audits against OWASP Top 10 (2021) and CWE classifications.
- Identifying the exact boundary between what static analyzers detect and what requires human code review.

### Evidence produced
- `vulnerable_app/app.py`, `vulnerable_app/init_db.py`
- `scan_results/bandit_before.txt`, `scan_results/bandit_before.json`
- `docs/MANUAL_AUDIT_CHECKLIST.md`
- `docs/DAILY_LOG.md`

### Pending work (Day 2 — 25 November 2026)
- Run controlled localhost PoC verification on `vulnerable_app` and capture before-state screenshots.
- Build `remediated_app/` fixing `V-01` through `V-10`.
- Re-run Bandit (`bandit_after.*`) to confirm 0 alerts and run automated security verification tests.

### Day 1 status
**Phase 1 & Phase 2: Complete.** Baseline SAST scan and manual OWASP/CWE audit are documented and committed locally.

---

## Day 2 — 25 November 2026

**Project:** CodeAlpha Task 3 — Secure Coding Review  
**Start time:** [Insert start time]  
**End time:** [Insert end time]  
**Break duration:** [Insert break duration]  
**Actual focused working hours:** [Insert focused hours]  

### Objectives
- Perform controlled localhost PoC verification against `vulnerable_app/app.py` to confirm real-world exploitability before patching.
- Capture before-state evidence screenshots in `assets/screenshots/`.
- Build the hardened application (`remediated_app/`) resolving all 10 findings (`V-01`–`V-10`) without `#nosec` suppressions.
- Re-run Bandit SAST (`bandit_after.*`) and execute automated security verification tests (`tests/security_verification.py`).

### Activities completed

| Task | Result |
|---|---|
| Controlled localhost PoC verification (`127.0.0.1:5000`) | Completed — confirmed unauthenticated `/admin/users` MD5 hash dump (`V-08`), SQLi login bypass (`admin' --` -> `302` admin session, `V-04`), SSTI/XSS (`49<script>alert(1)</script>`, `V-02`), path traversal (`..\app.py` source/secret leak, `V-06`), OS command injection (`127.0.0.1&whoami`, `V-05`), and active Werkzeug debugger on `0.0.0.0` (`V-09`) |
| Build hardened application (`remediated_app/`) | Completed — implemented environment-loaded `SECRET_KEY`, Jinja2 variable auto-escaping, `werkzeug.security` salted hashing, parameterized SQLite queries, `ipaddress` + TCP `socket` check replacing `shell=True`, `secure_filename` + `send_from_directory`, JSON allowlisting replacing `pickle`, `@login_required` / `@admin_required` RBAC, security headers, and `debug=False` on `127.0.0.1` |
| Post-remediation Bandit SAST scan (`Bandit 1.9.4`) | Passed — scanned 186 lines of code; **0 issues identified** (down from 13), `0` `#nosec` bypasses (`scan_results/bandit_after.txt`, `bandit_after.json`) |
| Automated security verification (`tests/security_verification.py`) | Passed — **10/10 security checks passed**, verifying all exploit payloads are blocked (`400`/`401`/`403`/`404` or escaped) while legitimate analyst/admin workflows remain functional |

### Problems encountered and resolutions
- **Eliminating `subprocess` completely:** Rather than trying to sanitize shell arguments around `ping`, replaced OS command execution with strict IP validation (`ipaddress.ip_address`) and a pure-Python TCP socket check, removing the command-injection surface entirely.
- **Preventing SSTI alongside XSS:** Interpolating user input into `render_template_string` via f-strings allowed both `<script>` injection and Jinja2 expression evaluation (`{{7*7}} -> 49`). Moving to a static template with `{{ msg }}` eliminated both vectors at once.

### Skills and knowledge developed
- Validating OWASP Top 10 flaws safely in an isolated localhost test environment using `curl.exe`.
- Implementing defense-in-depth Flask remediation (RBAC decorators, parameterized SQL, salted password hashes, safe file serving, JSON allowlisting, and HTTP security headers).
- Writing repeatable automated security regression tests using Flask's `test_client()`.

### Evidence produced
- `remediated_app/app.py`, `remediated_app/init_db.py`
- `scan_results/bandit_after.txt`, `scan_results/bandit_after.json`
- `tests/security_verification.py`
- Before/after evidence screenshots in `assets/screenshots/`

### Pending work (Day 3 — 26 November 2026)
- Write `docs/SECURITY_REVIEW_REPORT.md` (executive summary, risk matrix, before/after code diffs, Bandit metrics).
- Write `docs/SECURE_CODING_GUIDELINES.md` (Python/Flask best practices).
- Write final `README.md`, push `CodeAlpha_SecureCodingReview` to GitHub (`shettysanket06`), and close out Project 3.

### Day 2 status
**Phase 3 & Phase 4: Complete.** All 10 vulnerabilities verified, remediated, re-scanned with 0 Bandit alerts, and validated via 10/10 automated tests.

---

## Day 3 — 26 November 2026

**Project:** CodeAlpha Task 3 — Secure Coding Review (Final Report & GitHub Publication)  
**Start time:** [Insert start time]  
**End time:** [Insert end time]  
**Break duration:** [Insert break duration]  
**Actual focused working hours:** [Insert focused hours]  

### Objectives
- Write the formal Security Code Review Report (`docs/SECURITY_REVIEW_REPORT.md`) with executive summary, Bandit metrics, risk matrix, and per-finding vulnerable vs. remediated code diffs.
- Document reusable Python/Flask Secure Coding Guidelines (`docs/SECURE_CODING_GUIDELINES.md`).
- Finalize `README.md`, clean `.gitignore` (`reports/`), verify evidence screenshots, and publish `CodeAlpha_SecureCodingReview` to GitHub (`shettysanket06`).

### Activities completed

| Task | Result |
|---|---|
| Write `docs/SECURITY_REVIEW_REPORT.md` | Completed — documented all 10 findings (`V-01`–`V-10`), SAST blind spots caught manually, localhost PoC proofs, before/after code diffs, and 10/10 verification results |
| Write `docs/SECURE_CODING_GUIDELINES.md` | Completed — created reusable Python/Flask hardening standards across auth/crypto, access control, injection prevention, file handling/deserialization, and CI hygiene |
| Write final `README.md` & update `.gitignore` | Completed — summarized audit highlights, repository layout, and reproduction commands; ignored runtime `reports/` directories |
| Publish repository to GitHub | Completed — committed Day 3 documentation & screenshots on `main` and pushed to `https://github.com/shettysanket06/CodeAlpha_SecureCodingReview.git` |

### Evidence produced
- `docs/SECURITY_REVIEW_REPORT.md`
- `docs/SECURE_CODING_GUIDELINES.md`
- `README.md`
- Live GitHub repository (`shettysanket06/CodeAlpha_SecureCodingReview`)

### Project 3 final status
**Complete and published on GitHub.** Ready to begin Project 4 (Network Intrusion Detection System — Task 4) on 27 November 2026.


---

## Follow-up hardening — 29 November 2026

**Work type:** Second-pass source review and remediation on branch `security-hardening`  
**Start/end/break/focused hours:** [Record from actual timesheet; do not estimate]

### Additional issues discovered in first remediation
- Predictable seed account passwords were present as fallback values in the database initializer.
- Login and preference-import POST requests did not have CSRF protection.
- Session cookies did not set the Secure attribute.
- The diagnostic route accepted any valid IP address, rather than an explicitly authorized destination.
- Preference values were filtered by key but were not validated by expected type/value.
- The first automated test script relied on a preinitialized database and published demo credentials.

### Changes committed to the security-hardening branch
- Required FLASK_SECRET_KEY with a minimum length of 32 characters; removed random-per-process fallback.
- Removed automatic seeded accounts; schema initialization is separate from interactive administrator creation.
- Added Flask-WTF global CSRF protection and CSRF tokens for login/logout forms.
- Enabled Secure, HttpOnly and SameSite=Lax session-cookie settings.
- Restricted diagnostic IP targets to an explicit allowlist (loopback only by default).
- Tightened preference type/value validation and file path containment.
- Replaced the original test script with isolated temporary-database regression tests.
- Added a GitHub Actions workflow for automated tests and Bandit.
- Updated README, security report, manual checklist and secure-coding guidance to distinguish historical results from current verification.

### Verification status
The CI workflow was observed running after the initial workflow commit. Do not report the new test suite as passed until the workflow for the latest branch commit completes successfully. No focused hours are entered here because they must come from the actual timesheet.


### Follow-up verification outcome — 29 November 2026

- GitHub Actions ran the current hardened branch revision successfully.
- Security regression suite: **27 tests executed, 27 passed**.
- Bandit: **0 findings across 287 lines** in remediated_app; no #nosec suppressions.
- An earlier workflow attempt had discovered zero tests due to the default unittest filename pattern; the workflow was corrected to explicitly discover security_verification.py. The subsequent run executed the 27 cases above.
- This is a verified code/CI result, not proof of production readiness. Residual risks remain documented in docs/HARDENING_REVIEW.md.
