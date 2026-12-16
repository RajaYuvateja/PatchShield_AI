"""`subprocess_isolated`: temp workspace + scrubbed env + rlimits + hard timeout. Works where no Docker socket exists."""
import os
import signal
import site
import subprocess
import sys

from .base import CommandResult, SandboxRunner, now_ms

try:
    import resource
except ImportError:  # Windows
    resource = None


def _limits():
    os.setsid()
    if resource:
        for res, val in ((resource.RLIMIT_CPU, 30), (resource.RLIMIT_FSIZE, 20 * 1024 * 1024), (resource.RLIMIT_CORE, 0)):
            try:
                resource.setrlimit(res, (val, val))
            except (ValueError, OSError):
                pass


class SubprocessSandbox(SandboxRunner):
    mode = "subprocess_isolated"
    python = sys.executable

    def _env(self, ws):
        # Only a minimal allow-list is passed through: API keys, DB URLs, cloud creds etc. are all dropped.
        py_dir = os.path.dirname(sys.executable)
        if os.name == "nt":
            sysroot = os.environ.get("SYSTEMROOT", r"C:\Windows")
            return {
                "PATH": os.pathsep.join([py_dir, os.path.join(sysroot, "System32"), sysroot]),
                "SYSTEMROOT": sysroot,
                "WINDIR": os.environ.get("WINDIR", sysroot),
                "COMSPEC": os.environ.get("COMSPEC", os.path.join(sysroot, "System32", "cmd.exe")),
                "PATHEXT": os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
                "HOME": str(ws),
                "USERPROFILE": str(ws),
                "TEMP": str(ws),
                "TMP": str(ws),
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONHASHSEED": "0",
            }
        return {
            "PATH": os.pathsep.join([py_dir, "/usr/local/bin", "/usr/bin", "/bin"]),
            "HOME": str(ws),
            "TMPDIR": str(ws),
            "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUSERBASE": site.getuserbase() or "",
            "PYTHONHASHSEED": "0",
        }

    def run(self, ws, argv, timeout=60):
        t0, timed_out = now_ms(), False
        kw = {"preexec_fn": _limits} if os.name == "posix" else {}
        p = subprocess.Popen(argv, cwd=ws, env=self._env(ws), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kw)
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except Exception:
                p.kill()
            out, err = p.communicate()
        return CommandResult(argv, p.returncode, out or "", err or "", now_ms() - t0, timed_out)

    def describe(self):
        return {"mode": self.mode, "network_isolated": False, "env_scrubbed": True, "timeout_enforced": True,
                "rlimits": bool(resource) and os.name == "posix"}
