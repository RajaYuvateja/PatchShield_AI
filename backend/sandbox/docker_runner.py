"""`docker`: --network none, memory/CPU/pids limits, dropped caps, hard timeout."""
import shutil
import subprocess
import uuid

from .. import config
from .base import CommandResult, SandboxRunner, now_ms


def docker_ready() -> tuple[bool, str]:
    if not shutil.which("docker"):
        return False, "docker CLI not found"
    try:
        if subprocess.run(["docker", "info"], capture_output=True, timeout=4).returncode != 0:
            return False, "docker daemon not reachable"
        if subprocess.run(["docker", "image", "inspect", config.DOCKER_IMAGE], capture_output=True, timeout=6).returncode != 0:
            return False, f"image {config.DOCKER_IMAGE} missing (docker build -t {config.DOCKER_IMAGE} backend/sandbox)"
        return True, "ok"
    except Exception as e:
        return False, str(e)[:100]


class DockerSandbox(SandboxRunner):
    mode = "docker"
    python = "python"

    def run(self, ws, argv, timeout=60):
        name, t0 = f"patchshield-{uuid.uuid4().hex[:10]}", now_ms()
        cmd = ["docker", "run", "--rm", "--name", name, "--network", "none", "--memory", "256m", "--cpus", "1",
               "--pids-limit", "128", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp",
               "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{ws}:/work", "-w", "/work", config.DOCKER_IMAGE, *argv]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return CommandResult(argv, r.returncode, r.stdout, r.stderr, now_ms() - t0)
        except subprocess.TimeoutExpired as e:
            subprocess.run(["docker", "kill", name], capture_output=True)
            return CommandResult(argv, -9, (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or ""),
                                 "timeout", now_ms() - t0, True)

    def describe(self):
        return {"mode": self.mode, "network_isolated": True, "memory": "256m", "cpus": 1, "image": config.DOCKER_IMAGE}
