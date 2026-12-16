import hashlib
import pytest
from app import auth

pytestmark = pytest.mark.security


def test_secret_not_hardcoded():
    assert auth.SECRET_KEY != "supersecret123" and len(auth.SECRET_KEY) >= 16


def test_password_not_stored_with_md5_or_sha1():
    h = auth.hash_password("hunter2")
    assert h != hashlib.md5(b"hunter2").hexdigest()
    assert h != hashlib.sha1(b"hunter2").hexdigest()
    assert len(h) >= 64
