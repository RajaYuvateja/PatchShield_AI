import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_REPO = ROOT / "sample_vuln_repo"
BENCH_DIR = ROOT / "benchmarks"


def _load_dotenv(path: Path):
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k:
            os.environ.setdefault(k, v)


_load_dotenv(ROOT / ".env")

_db = os.getenv("DATABASE_URL", f"sqlite:///{ROOT / 'patchshield.db'}")
DATABASE_URL = _db.replace("postgres://", "postgresql://", 1) if _db.startswith("postgres://") else _db

SANDBOX_MODE = os.getenv("SANDBOX_MODE", "auto")  # auto | docker | subprocess_isolated
DOCKER_IMAGE = os.getenv("SANDBOX_DOCKER_IMAGE", "patchshield-sandbox:latest")
SANDBOX_TIMEOUT = int(os.getenv("SANDBOX_TIMEOUT", "60"))
MAX_RETRIES = 1  # hard cap: attempt 1 + at most ONE self-correction retry
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()] or ["*"]
ALLOW_LOCAL_PATHS = os.getenv("PATCHSHIELD_ALLOW_LOCAL_PATHS") == "1"

GEMINI_API_KEY = (os.getenv("GEMINI_API_KEY") or "").strip() or None
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
OPENAI_API_KEY = (os.getenv("OPENAI_API_KEY") or "").strip() or None
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "40"))
