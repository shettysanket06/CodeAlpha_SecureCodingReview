import os
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# This key and these users are test fixtures only; never reuse them in a deployment.
os.environ["FLASK_SECRET_KEY"] = "test-only-not-a-deployment-secret-1234567890"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "remediated_app"))
import app as hardened_app  # noqa: E402
from init_db import create_user, initialize_database  # noqa: E402

TEST_USERS = (
    ("analyst1", "Test-Analyst-Password-2026!", "analyst", "analyst@test.invalid"),
    ("admin1", "Test-Admin-Password-2026!", "admin", "admin@test.invalid"),
)


class SecurityVerification(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="corpportal-test-")
        root = Path(self.temp_dir.name)
        self.database = root / "test.db"
        self.reports = root / "reports"
        self.reports.mkdir()
        (self.reports / "welcome.txt").write_text("test report", encoding="utf-8")

        initialize_database(self.database)
        for account in TEST_USERS:
            create_user(self.database, *account)

        hardened_app.DB_PATH = str(self.database)
        hardened_app.REPORTS_DIR = str(self.reports)
        hardened_app.PING_ALLOWED_IPS = {
            hardened_app.ipaddress.ip_address("127.0.0.1"),
            hardened_app.ipaddress.ip_address("::1"),
        }
        hardened_app.app.config.update(
            TESTING=True,
            WTF_CSRF_ENABLED=True,
            SESSION_COOKIE_SECURE=True,
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE="Lax",
        )
        self.client = hardened_app.app.test_client()
        self.base_url = "https://localhost"

    def tearDown(self):
        self.temp_dir.cleanup()

    def token(self):
        response = self.client.get("/login", base_url=self.base_url)
        self.assertEqual(response.status_code, 200)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match, "Login form must include CSRF token.")
        return match.group(1).decode("utf-8")

    def login(self, username="analyst1", password="Test-Analyst-Password-2026!"):
        return self.client.post(
            "/login",
            base_url=self.base_url,
            data={
                "username": username,
                "password": password,
                "csrf_token": self.token(),
            },
            headers=self.same_origin_headers(),
        )

    def same_origin_headers(self):
        return {"Referer": self.base_url + "/login"}

    def csrf_headers(self):
        return {"X-CSRFToken": self.token(), **self.same_origin_headers()}

    def test_login_requires_csrf_token(self):
        response = self.client.post(
            "/login",
            base_url=self.base_url,
            data={"username": "analyst1", "password": "Test-Analyst-Password-2026!"},
        )
        self.assertEqual(response.status_code, 400)

    def test_login_rejects_invalid_csrf_token(self):
        response = self.client.post(
            "/login", base_url=self.base_url,
            data={"username": "analyst1", "password": "Test-Analyst-Password-2026!",
                  "csrf_token": "invalid"},
        )
        self.assertEqual(response.status_code, 400)

    def test_valid_login_succeeds(self):
        self.assertEqual(self.login().status_code, 303)

    def test_invalid_password_is_rejected(self):
        response = self.client.post(
            "/login", base_url=self.base_url,
            data={"username": "analyst1", "password": "wrong", "csrf_token": self.token()},
            headers=self.same_origin_headers(),
        )
        self.assertEqual(response.status_code, 401)

    def test_sql_injection_login_bypass_is_rejected(self):
        response = self.client.post(
            "/login", base_url=self.base_url,
            data={"username": "admin1' --", "password": "wrong", "csrf_token": self.token()},
            headers=self.same_origin_headers(),
        )
        self.assertEqual(response.status_code, 401)

    def test_session_cookie_has_secure_httponly_and_samesite(self):
        response = self.login()
        cookie_headers = response.headers.getlist("Set-Cookie")
        cookie = next((value for value in cookie_headers if value.startswith("session=")), "")
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_security_headers_are_present(self):
        response = self.client.get("/", base_url=self.base_url)
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("frame-ancestors 'none'", response.headers.get("Content-Security-Policy", ""))
        self.assertEqual(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")

    def test_xss_and_ssti_payload_is_escaped(self):
        response = self.client.get(
            "/",
            base_url=self.base_url,
            query_string={"msg": "{{7*7}}<script>alert(1)</script>"},
        )
        body = response.get_data(as_text=True)
        self.assertNotIn("<script>", body)
        self.assertIn("&lt;script&gt;", body)
        self.assertIn("{{7*7}}", body)
        self.assertNotIn(">49<", body)

    def test_protected_routes_reject_unauthenticated_users(self):
        token = self.token()
        cases = [
            self.client.get("/search", base_url=self.base_url),
            self.client.get("/ping", base_url=self.base_url),
            self.client.get("/download", base_url=self.base_url),
            self.client.post("/import_prefs", base_url=self.base_url,
                             data={"csrf_token": token, "data": "{}"},
                             headers={"Referer": self.base_url + "/login"}),
            self.client.get("/admin/users", base_url=self.base_url),
        ]
        self.assertEqual([case.status_code for case in cases], [401, 401, 401, 401, 401])

    def test_non_admin_cannot_access_admin_export(self):
        self.assertEqual(self.login().status_code, 303)
        self.assertEqual(self.client.get("/admin/users", base_url=self.base_url).status_code, 403)

    def test_admin_export_omits_password_hashes(self):
        self.assertEqual(
            self.login("admin1", "Test-Admin-Password-2026!").status_code, 303
        )
        response = self.client.get("/admin/users", base_url=self.base_url)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["users"])
        self.assertNotIn("password_hash", response.get_data(as_text=True))

    def test_search_sql_injection_payload_returns_no_rows(self):
        self.assertEqual(self.login().status_code, 303)
        response = self.client.get(
            "/search", base_url=self.base_url,
            query_string={"q": "' OR 1=1 --"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["results"], [])

    def test_search_rejects_oversized_input(self):
        self.login()
        response = self.client.get(
            "/search", base_url=self.base_url, query_string={"q": "a" * 101}
        )
        self.assertEqual(response.status_code, 400)

    def test_ping_rejects_non_ip_input(self):
        self.login()
        response = self.client.get(
            "/ping", base_url=self.base_url,
            query_string={"host": "127.0.0.1&whoami"},
        )
        self.assertEqual(response.status_code, 400)

    def test_ping_rejects_non_allowlisted_address(self):
        self.login()
        response = self.client.get(
            "/ping", base_url=self.base_url, query_string={"host": "192.0.2.10"}
        )
        self.assertEqual(response.status_code, 403)

    def test_ping_only_connects_to_allowlisted_address(self):
        self.login()
        with patch.object(hardened_app.socket, "create_connection") as connect:
            context = connect.return_value
            context.__enter__.return_value = object()
            context.__exit__.return_value = False
            response = self.client.get(
                "/ping", base_url=self.base_url, query_string={"host": "127.0.0.1"}
            )
        self.assertEqual(response.status_code, 200)
        connect.assert_called_once_with(("127.0.0.1", 5000), timeout=2)

    def test_path_traversal_is_rejected(self):
        self.login()
        response = self.client.get(
            "/download", base_url=self.base_url, query_string={"file": "../app.py"}
        )
        self.assertEqual(response.status_code, 404)

    def test_legitimate_report_download_works(self):
        self.login()
        response = self.client.get(
            "/download", base_url=self.base_url, query_string={"file": "welcome.txt"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"test report", response.data)
        self.assertIn("attachment", response.headers.get("Content-Disposition", ""))

    def test_preferences_reject_cross_origin_referer(self):
        self.login()
        response = self.client.post(
            "/import_prefs", base_url=self.base_url,
            data={"data": "{}", "csrf_token": self.token()},
            headers={"Referer": "https://attacker.invalid/"},
        )
        self.assertEqual(response.status_code, 400)

    def test_preferences_reject_missing_csrf(self):
        self.login()
        response = self.client.post(
            "/import_prefs", base_url=self.base_url, data={"data": "{}"}
        )
        self.assertEqual(response.status_code, 400)

    def test_preferences_reject_invalid_json(self):
        self.login()
        response = self.client.post(
            "/import_prefs", base_url=self.base_url,
            data={"data": "not-json", **{"csrf_token": self.token()}},
            headers=self.same_origin_headers(),
        )
        self.assertEqual(response.status_code, 400)

    def test_preferences_reject_non_object_json(self):
        self.login()
        response = self.client.post(
            "/import_prefs", base_url=self.base_url,
            data={"data": "[]", "csrf_token": self.token()},
            headers=self.same_origin_headers(),
        )
        self.assertEqual(response.status_code, 400)

    def test_preferences_reject_unknown_key(self):
        self.login()
        response = self.client.post(
            "/import_prefs", base_url=self.base_url,
            data={"data": '{"theme":"dark","is_admin":true}', "csrf_token": self.token()},
            headers=self.same_origin_headers(),
        )
        self.assertEqual(response.status_code, 400)

    def test_preferences_reject_invalid_types_and_values(self):
        self.login()
        payloads = (
            '{"notifications":"yes"}',
            '{"theme":"neon"}',
            '{"language":"english"}',
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                response = self.client.post(
                    "/import_prefs", base_url=self.base_url,
                    data={"data": payload, "csrf_token": self.token()},
                    headers=self.same_origin_headers(),
                )
                self.assertEqual(response.status_code, 400)

    def test_valid_preferences_are_accepted(self):
        self.login()
        response = self.client.post(
            "/import_prefs", base_url=self.base_url,
            data={
                "data": '{"theme":"dark","notifications":false,"language":"en"}',
                "csrf_token": self.token(),
            },
            headers=self.same_origin_headers(),
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["loaded_preferences"]["theme"], "dark")

    def test_logout_requires_csrf_and_clears_session(self):
        self.login()
        response = self.client.post(
            "/logout", base_url=self.base_url, data={"csrf_token": self.token()},
            headers=self.same_origin_headers(),
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.client.get("/search", base_url=self.base_url).status_code, 401)

    def test_database_initializer_does_not_seed_any_users(self):
        with tempfile.TemporaryDirectory() as directory:
            database = initialize_database(Path(directory) / "empty.db")
            with sqlite3.connect(database) as conn:
                user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        self.assertEqual(user_count, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
