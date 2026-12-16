import time

from .. import config
from .docker_runner import DockerSandbox, docker_ready
from .subprocess_runner import SubprocessSandbox

_cache = {"t": 0, "v": None}


def capabilities():
    if _cache["v"] and time.time() - _cache["t"] < 30:
        return _cache["v"]
    ok, why = docker_ready() if config.SANDBOX_MODE in ("auto", "docker") else (False, "disabled by SANDBOX_MODE")
    mode = "docker" if ok else "subprocess_isolated"
    v = {"docker_available": ok, "docker_detail": why, "active_mode": mode, "requested_mode": config.SANDBOX_MODE}
    _cache.update(t=time.time(), v=v)
    return v


def get_runner():
    return DockerSandbox() if capabilities()["active_mode"] == "docker" else SubprocessSandbox()
