import hashlib
import sqlite3
import os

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
    sample_users = [
        ("admin", hashlib.md5(b"Admin@123").hexdigest(), "admin", "admin@corp.example"),
        ("sanket", hashlib.md5(b"User@123").hexdigest(), "analyst", "sanket@corp.example"),
        ("priya", hashlib.md5(b"Pass@2026").hexdigest(), "staff", "priya@corp.example"),
    ]
    for u, p, r, e in sample_users:
        cur.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, email) VALUES (?, ?, ?, ?)",
            (u, p, r, e),
        )
    conn.commit()
    conn.close()
    print(f"Initialized database at {DB_PATH}")

if __name__ == "__main__":
    init_database()
