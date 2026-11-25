import os
import sys

sys.path.insert(0, os.path.abspath("remediated_app"))
import app as hardened_app

client = hardened_app.app.test_client()
results = []

def check(name, condition, detail):
    status = "PASS" if condition else "FAIL"
    results.append((name, status, detail))
    print(f"[{status}] {name} -> {detail}")

# 1. V-08: Unauthenticated /admin/users blocked (401)
r = client.get("/admin/users")
check("V-08 Unauthenticated /admin/users blocked", r.status_code == 401, f"HTTP {r.status_code}")

# 2. V-04: SQLi login bypass blocked (401)
r = client.post("/login", data={"username": "admin' --", "password": "wrong"})
check("V-04 SQLi login bypass blocked", r.status_code == 401, f"HTTP {r.status_code}")

# 3. V-02: Reflected XSS & SSTI escaped / not evaluated
r = client.get("/?msg={{7*7}}<script>alert(1)</script>")
body = r.get_data(as_text=True)
check(
    "V-02 XSS & SSTI neutralized",
    ("49" not in body) and ("<script>" not in body) and ("&lt;script&gt;" in body),
    "Template expression not evaluated; <script> HTML-escaped",
)

# 4. V-10: Security headers present
check(
    "V-10 Security headers present",
    r.headers.get("X-Frame-Options") == "DENY"
    and r.headers.get("X-Content-Type-Options") == "nosniff"
    and "default-src" in r.headers.get("Content-Security-Policy", ""),
    "X-Frame-Options, X-Content-Type-Options, CSP verified",
)

# 5. Valid non-admin login works (sanket / User@123)
r = client.post("/login", data={"username": "sanket", "password": "User@123"})
check("V-03 Salted hash login (analyst)", r.status_code == 302, f"HTTP {r.status_code}")

# 6. V-08b: Non-admin blocked from /admin/users (403)
r = client.get("/admin/users")
check("V-08 Non-admin RBAC enforcement", r.status_code == 403, f"HTTP {r.status_code}")

# 7. V-05: OS Command Injection blocked (400 Invalid IP)
r = client.get("/ping?host=127.0.0.1%26whoami")
check("V-05 Command injection blocked", r.status_code == 400, f"HTTP {r.status_code}")

# 8. V-06: Path Traversal blocked (404)
r = client.get("/download?file=..\\app.py")
check("V-06 Path traversal blocked", r.status_code == 404, f"HTTP {r.status_code}")

# 9. V-07: Non-JSON / pickle payload rejected (400)
r = client.post("/import_prefs", data={"data": "gASV..."})
check("V-07 Untrusted pickle payload rejected", r.status_code == 400, f"HTTP {r.status_code}")

# 10. V-08c: Admin login accesses /admin/users without password hashes
client.post("/login", data={"username": "admin", "password": "Admin@123"})
r = client.get("/admin/users")
payload = r.get_json()
has_4_cols = all(len(row) == 4 for row in payload.get("users", []))
check("V-08 Admin export authorized & hash-free", r.status_code == 200 and has_4_cols, f"HTTP {r.status_code}, 4 fields per user")

failed = [x for x in results if x[1] == "FAIL"]
print(f"\nSummary: {len(results) - len(failed)}/{len(results)} security checks passed.")
sys.exit(1 if failed else 0)
