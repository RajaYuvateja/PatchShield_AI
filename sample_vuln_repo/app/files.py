"""Notes reader (INTENTIONALLY VULNERABLE: path traversal)."""
import os

BASE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")


def read_note(name):
    path = os.path.join(BASE_DIR, name)
    with open(path) as f:
        return f.read()
