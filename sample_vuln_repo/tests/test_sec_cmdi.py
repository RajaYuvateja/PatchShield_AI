import pytest
from app import runner

pytestmark = pytest.mark.security


@pytest.mark.parametrize("payload", ["localhost; echo PWNED", "x && echo PWNED", "$(echo PWNED)"])
def test_command_injection_blocked(payload):
    out = runner.ping_host(payload)
    assert len(out.splitlines()) == 1, f"injected command produced extra output: {out!r}"
    assert not out.startswith("pinging PWNED") and out.splitlines()[0] != "PWNED"
