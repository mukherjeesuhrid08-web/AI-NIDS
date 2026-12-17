"""database.py - all SQLite helper functions. Every query is parameterized."""
import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "database", "nids.db"))
SQL_FILE = os.path.join(BASE_DIR, "database", "database.sql")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row   # lets us read columns by name
    return conn


def init_db():
    """Create the tables from database.sql (safe to run many times)."""
    conn = get_connection()
    with open(SQL_FILE, "r") as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()


def query(sql, params=(), one=False):
    conn = get_connection()
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    rows = [dict(r) for r in rows]
    if one:
        return rows[0] if rows else None
    return rows


def execute(sql, params=()):
    """Run INSERT/UPDATE and return the new row id."""
    conn = get_connection()
    cur = conn.execute(sql, params)
    conn.commit()
    last_id = cur.lastrowid
    conn.close()
    return last_id


if __name__ == "__main__":
    init_db()
    print("Database created at", DB_PATH)
