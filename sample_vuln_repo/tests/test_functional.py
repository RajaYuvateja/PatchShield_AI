"""Behaviour that MUST be identical before and after patching."""
import sqlite3
from app import auth, db, files, runner, session


def _conn():
    c = sqlite3.connect(":memory:")
    db.init_db(c)
    return c


def test_find_user_returns_match():
    rows = db.find_user(_conn(), "alice")
    assert len(rows) == 1 and rows[0][1] == "alice" and rows[0][2] == "admin"


def test_find_user_unknown_is_empty():
    assert db.find_user(_conn(), "nobody") == []


def test_ping_host_echoes():
    assert runner.ping_host("localhost") == "pinging localhost"


def test_password_roundtrip():
    h = auth.hash_password("hunter2")
    assert auth.verify_password("hunter2", h)
    assert not auth.verify_password("wrong", h)


def test_read_note():
    assert "Welcome" in files.read_note("welcome.txt")


def test_session_roundtrip():
    assert session.load_session(session.dump_session({"user": "alice"})) == {"user": "alice"}
