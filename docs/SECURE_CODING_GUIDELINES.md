# Python & Flask Secure Coding Guidelines

Practical defensive coding standards derived from the CorpPortal security audit (`CodeAlpha_SecureCodingReview`).

## 1. Authentication & Cryptography
- **Never hardcode secrets** (`SECRET_KEY`, API tokens, DB credentials). Load them from environment variables or a dedicated secrets manager.
- **Use adaptive, salted password hashing** (`werkzeug.security.generate_password_hash`, Argon2, or bcrypt). Never use MD5, SHA-1, or unsalted SHA-256 for passwords.
- **Clear and rotate sessions on login** (`session.clear()`) to prevent session fixation, and set `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = "Lax"`, and `SESSION_COOKIE_SECURE = True` (over HTTPS).

## 2. Access Control
- **Default deny:** Protect every non-public endpoint explicitly with `@login_required` or role-specific decorators (`@admin_required`).
- **Enforce least-privilege data exposure:** Select only required columns in SQL queries; never serialize password hashes or internal tokens in API responses.

## 3. Injection Prevention
- **SQL Injection:** Always use parameterized queries (`?` in SQLite, `%s` in psycopg2/MySQL) or an ORM. Never concatenate or f-string user input into SQL.
- **OS Command Injection:** Prefer native Python libraries (`ipaddress`, `socket`, `pathlib`, `shutil`) over `subprocess`. If an external binary is unavoidable, pass an argument list with `shell=False` and strict allowlist validation.
- **XSS & SSTI:** Never interpolate user input into `render_template_string()`. Render static templates and pass user data as template variables so Jinja2 auto-escaping applies.

## 4. File Handling & Deserialization
- **Path Traversal:** Sanitize filenames with `werkzeug.utils.secure_filename()`, validate against an allowlist or base directory, and serve downloads with `send_from_directory(..., as_attachment=True)`.
- **Deserialization:** Never pass untrusted data to `pickle`, `yaml.load` (use `yaml.safe_load`), or `eval`/`exec`. Use `json.loads()` with explicit schema and key allowlists.

## 5. Deployment & CI Security Hygiene
- **Never run `debug=True` in production**, and bind local dev servers to `127.0.0.1` instead of `0.0.0.0`.
- **Add HTTP defense-in-depth headers:** `Content-Security-Policy`, `X-Frame-Options: DENY`, and `Content-Type-Options: nosniff`.
- **Pair SAST with manual review:** Run automated tools like Bandit in CI on every commit, and perform targeted manual reviews for authorization, business logic, template context, and file-path boundaries.
