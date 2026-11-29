import argparse
import getpass
import os
import re
import sqlite3
from pathlib import Path

from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "portal.db"


def initialize_database(db_path=DEFAULT_DB_PATH):
    """Create the schema only; never create accounts with predictable passwords."""
    db_path = Path(db_path).expanduser().resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'staff')),
                email TEXT NOT NULL
            )
        """)

    reports_dir = Path(
        os.environ.get("CORP_REPORTS_DIR", str(BASE_DIR / "reports"))
    ).expanduser().resolve()
    reports_dir.mkdir(parents=True, exist_ok=True)
    notice_path = reports_dir / "welcome.txt"
    if not notice_path.exists():
        notice_path.write_text(
            "CorpPortal local demonstration notice. No sensitive data is stored here.\\n",
            encoding="utf-8",
        )
    return db_path


def create_user(db_path, username, password, role, email):
    username = username.strip()
    email = email.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
        raise ValueError("Username must be 3–64 letters, numbers, dots, underscores or hyphens.")
    if role not in {"admin", "analyst", "staff"}:
        raise ValueError("Role must be admin, analyst or staff.")
    if not 14 <= len(password) <= 1024:
        raise ValueError("Password must contain 14–1024 characters.")
    if not email or len(email) > 254 or "@" not in email:
        raise ValueError("A valid email address is required.")

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, email) VALUES (?, ?, ?, ?)",
            (username, generate_password_hash(password), role, email),
        )


def main():
    parser = argparse.ArgumentParser(description="Initialize the CorpPortal SQLite database.")
    parser.add_argument(
        "--database",
        default=os.environ.get("CORP_DB_PATH", str(DEFAULT_DB_PATH)),
        help="Database path (defaults to remediated_app/portal.db).",
    )
    parser.add_argument(
        "--create-admin",
        action="store_true",
        help="Create an initial administrator through hidden interactive password entry.",
    )
    args = parser.parse_args()

    db_path = initialize_database(args.database)
    print(f"Database schema initialized at {db_path}; no default users were created.")

    if args.create_admin:
        username = input("Admin username: ").strip()
        email = input("Admin email: ").strip()
        password = getpass.getpass("Admin password (14+ characters): ")
        confirmation = getpass.getpass("Confirm admin password: ")
        if password != confirmation:
            raise SystemExit("Passwords did not match; no account was created.")
        create_user(db_path, username, password, "admin", email)
        print(f"Administrator '{username}' created. Password was not displayed.")


if __name__ == "__main__":
    main()
