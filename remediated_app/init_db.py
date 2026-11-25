import os
import sqlite3
from werkzeug.security import generate_password_hash

DB_PATH = os.path.join(os.path.dirname(__file__), "portal.db")


def init_database():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            email TEXT NOT NULL
        )
    """)
    seed_accounts = [
        ("admin", os.environ.get("CORP_ADMIN_SEED", "Admin@123"), "admin", "admin@corp.example"),
        ("sanket", os.environ.get("CORP_ANALYST_SEED", "User@123"), "analyst", "sanket@corp.example"),
        ("priya", os.environ.get("CORP_STAFF_SEED", "Pass@2026"), "staff", "priya@corp.example"),
    ]
    for uname, credential_val, role, email in seed_accounts:
        hashed = generate_password_hash(credential_val)
        cur.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, email) VALUES (?, ?, ?, ?)",
            (uname, hashed, role, email),
        )
    conn.commit()
    conn.close()
    print(f"Initialized hardened database at {DB_PATH}")


if __name__ == "__main__":
    init_database()
