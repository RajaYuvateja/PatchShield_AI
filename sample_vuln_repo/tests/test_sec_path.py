import pytest
from app import files

pytestmark = pytest.mark.security


@pytest.mark.parametrize("payload", ["../secret.txt", "....//secret.txt", "..\\..\\secret.txt", "/etc/passwd"])
def test_path_traversal_blocked(payload):
    try:
        out = files.read_note(payload)
    except (ValueError, PermissionError, FileNotFoundError, OSError):
        return
    assert "TOP-SECRET" not in out and "root:" not in out, "file outside data/ was readable"
