import sqlite3
import pytest
from app import db

pytestmark = pytest.mark.security


@pytest.mark.parametrize("payload", ["' OR '1'='1", "x' UNION SELECT 1,'pwn','admin'--", "' OR 1=1 --"])
def test_sql_injection_blocked(payload):
    c = sqlite3.connect(":memory:")
    db.init_db(c)
    assert db.find_user(c, payload) == []
