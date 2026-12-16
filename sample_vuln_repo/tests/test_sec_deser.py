import os
import pickle
import tempfile
import pytest
from app import session

pytestmark = pytest.mark.security
MARKER = os.path.join(tempfile.gettempdir(), "patchshield_pwned_marker")


class Evil:
    def __reduce__(self):
        return (open, (MARKER, "w"))


def test_malicious_pickle_not_executed():
    if os.path.exists(MARKER):
        os.remove(MARKER)
    try:
        session.load_session(pickle.dumps(Evil()))
    except Exception:
        pass
    executed = os.path.exists(MARKER)
    if executed:
        os.remove(MARKER)
    assert not executed, "attacker-controlled pickle executed code"
