import json
import platform
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, model_validator

from . import config, db, samples
from .analyzer.context import engine_name
from .analyzer.engine import bandit_available
from .benchmarks import run_benchmarks
from .patcher import llm
from .pipeline import create_job, execute_job, run_async
from .sandbox import capabilities


@asynccontextmanager
async def lifespan(app):
    db.init_db()
    yield


app = FastAPI(title="PatchShield AI", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=config.CORS_ORIGINS, allow_methods=["*"], allow_headers=["*"])


class ScanRequest(BaseModel):
    sample_id: str | None = None
    code: str | None = Field(default=None, max_length=50_000)
    repo_path: str | None = None
    wait: bool = True

    @model_validator(mode="after")
    def one_source(self):
        if sum(bool(x) for x in (self.sample_id, self.code, self.repo_path)) != 1:
            raise ValueError("provide exactly one of sample_id, code, repo_path")
        return self


class BenchRequest(BaseModel):
    repeats: int = Field(default=3, ge=1, le=10)


@app.get("/health")
def health():
    cap = capabilities()
    return {"status": "ok", "service": "PatchShield AI", "sandbox": cap, "llm": {"provider": llm.provider(), "mode": "live-llm" if llm.provider() else "fallback-template"},
            "analyzers": {"bandit": bandit_available(), "context_engine": engine_name()},
            "database": config.DATABASE_URL.split(":")[0], "python": platform.python_version(),
            "local_repo_paths_enabled": config.ALLOW_LOCAL_PATHS}


@app.get("/api/samples")
def list_samples():
    return {"samples": samples.listing()}


@app.post("/api/scans/run")
def run_scan(req: ScanRequest):
    body = req.model_dump(exclude={"wait"})
    try:
        if req.sample_id and not samples.get(req.sample_id):
            raise HTTPException(404, f"unknown sample_id '{req.sample_id}'")
        jid = create_job(body)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if req.wait:
        return execute_job(jid, body)
    run_async(jid, body)
    return {"job_id": jid, "status": "QUEUED"}


@app.get("/api/scans")
def scans(limit: int = 50):
    return {"scans": db.summaries(min(limit, 200))}


@app.get("/api/scans/{job_id}")
def scan(job_id: str):
    r = db.load(job_id)
    if r is None:
        raise HTTPException(404, "job not found")
    return r


@app.get("/api/benchmarks")
def get_benchmarks():
    p = config.BENCH_DIR / "benchmark_results.json"
    if not p.is_file():
        return {"available": False}
    data = json.loads(p.read_text(encoding="utf-8"))
    data["available"] = True
    return data


@app.post("/api/benchmarks/run")
def benchmarks(req: BenchRequest = BenchRequest()):
    return run_benchmarks(req.repeats)


_DIST = config.ROOT / "frontend" / "dist"
if _DIST.is_dir():
    _DIST_RESOLVED = _DIST.resolve()
    _ASSETS = _DIST / "assets"
    if _ASSETS.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_ASSETS)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_frontend(full_path: str):
        if full_path == "health" or full_path == "api" or full_path.startswith("api/"):
            raise HTTPException(404, "not found")
        if full_path:
            candidate = (_DIST / full_path).resolve()
            if _DIST_RESOLVED in candidate.parents and candidate.is_file():
                return FileResponse(candidate)
        return FileResponse(_DIST / "index.html")
