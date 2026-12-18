
"""database.py - SQLite helper functions."""
import os
import sqlite3
import tempfile

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Vercel uses temporary writable storage
if os.environ.get("VERCEL"):
    DB_PATH = os.path.join(tempfile.gettempdir(), "nids.db")
else:
    DB_PATH = os.environ.get(
        "DB_PATH",
        os.path.join(BASE_DIR, "database", "nids.db")
    )

SQL_FILE = os.path.join(BASE_DIR, "database", "database.sql")


def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    try:
        with open(SQL_FILE, "r", encoding="utf-8") as f:
            conn.executescript(f.read())
        conn.commit()
    finally:
        conn.close()


def query(sql, params=(), one=False):
    conn = get_connection()
    try:
        rows = conn.execute(sql, params).fetchall()
        rows = [dict(r) for r in rows]

        if one:
            return rows[0] if rows else None

        return rows
    finally:
        conn.close()


def execute(sql, params=()):
    conn = get_connection()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    print("Database created at", DB_PATH)
