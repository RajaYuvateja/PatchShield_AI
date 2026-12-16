import os
import shutil
import tempfile
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

IGNORE = shutil.ignore_patterns(".git", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache", "*.pyc")


@dataclass
class CommandResult:
    argv: list
    returncode: int
    stdout: str
    stderr: str
    duration_ms: float
    timed_out: bool = False

    def to_dict(self):
        return {"command": " ".join(self.argv), "returncode": self.returncode, "stdout": self.stdout[-6000:],
                "stderr": self.stderr[-3000:], "duration_ms": round(self.duration_ms, 1), "timed_out": self.timed_out}


class SandboxRunner(ABC):
    mode = "abstract"
    python = "python"

    def prepare(self, src: Path) -> Path:
        ws = Path(tempfile.mkdtemp(prefix="patchshield_ws_"))
        shutil.copytree(src, ws / "project", ignore=IGNORE)
        return ws / "project"

    def cleanup(self, ws: Path):
        shutil.rmtree(Path(ws).parent, ignore_errors=True)

    @abstractmethod
    def run(self, ws: Path, argv: list, timeout: int = 60) -> CommandResult: ...

    def describe(self) -> dict:
        return {"mode": self.mode}


def now_ms():
    return time.perf_counter() * 1000
