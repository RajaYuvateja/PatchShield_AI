"""Credential helpers (INTENTIONALLY VULNERABLE: hardcoded secret + weak password hash)."""
import hashlib

SECRET_KEY = "supersecret123"


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def verify_password(password, stored):
    return hash_password(password) == stored
