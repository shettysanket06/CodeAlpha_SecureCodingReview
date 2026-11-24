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
