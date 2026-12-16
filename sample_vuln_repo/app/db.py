"""User directory backed by SQLite (INTENTIONALLY VULNERABLE: SQL injection)."""
import sqlite3


def init_db(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.executemany(
        "INSERT INTO users (username, role) VALUES (?, ?)",
        [("alice", "admin"), ("bob", "user")],
    )
    conn.commit()


def find_user(conn, username):
    query = "SELECT id, username, role FROM users WHERE username = '" + username + "'"
    return conn.execute(query).fetchall()
