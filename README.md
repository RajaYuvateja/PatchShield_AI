# PatchShield AI

**Verify-before-merge security patching.** Deterministic static scanners locate the vulnerability, `tree-sitter` slices only the enclosing context, a bounded patcher synthesizes a *minimal* unified diff, and an isolated sandbox proves the fix compiles, passes static re-scan, and passes functional + exploit regression tests before anything is offered for human merge. If the fix cannot be proven within the 1-retry cap, the pipeline **fails closed**.

ActTrident AI Hackathon 2026 — Round 2 (Engineer & Secure), Secure SDLC track.

## Problem statement

AI code-fix tools often emit plausible patches that silently break existing behavior, introduce regressions, or only mask a static warning without stopping the exploit. Because teams cannot trust unverified AI patches, security findings pile up in backlog. PatchShield AI treats every generated patch as an untrusted hypothesis and promotes it to `VERIFIED_READY` **only** when deterministic evidence proves both security remediation and functional preservation—while keeping the source repository completely untouched.

## Verify-before-merge approach

1. **Detect deterministically** (`backend/analyzer/rules.py` AST rules + `bandit` corroboration): pinpoints file, line, CWE, OWASP category, and severity. No LLM is involved in vulnerability detection.
2. **Slice minimal context** (`backend/analyzer/context.py`): `tree-sitter` (`tree-sitter-python`) extracts only the enclosing function/statement (including decorators) and top-level imports, with `ast` and `line-window` fallbacks.
3. **Synthesize a minimal unified diff** (`backend/patcher/`): uses live LLM JSON-schema synthesis (`GEMINI_API_KEY` or `OPENAI_API_KEY`) when configured, or deterministic rule-guided templates (`templates.py`) otherwise.
4. **Verify in a throwaway sandbox** (`backend/sandbox/`): copies the target project into an isolated workspace, applies the unified diff strictly (`patchapply.py`), compiles (`py_compile`), re-runs both `patchshield-rules` and `bandit` inside the sandbox, and executes `pytest` (functional tests must stay green; security exploit tests must flip from fail to pass).
5. **Bounded 1-retry self-correction** (`backend/pipeline.py`): if verification fails, failure logs (`py_compile` / static re-scan / `pytest` stdout & stderr) are fed back **at most once** (`MAX_RETRIES = 1`). A second failure, missing safe template, or patch mismatch immediately transitions to `FAILED_CLOSED`.
6. **Never auto-apply**: the source repository is hashed before and after execution (`source_untouched: true`). `VERIFIED_READY` produces a reviewable diff proposal only.

## System architecture & state machine

```text
React + Vite + Tailwind (frontend/)
        │  HTTP (/api/*, /health)
        ▼
FastAPI API & Pipeline (backend/main.py, pipeline.py) ──▶ SQLAlchemy (SQLite WAL | PostgreSQL)
        ├── analyzer/  rules.py (6 AST classes) + bandit + context.py (tree-sitter)
        ├── patcher/   llm.py (Gemini | OpenAI JSON schema) + templates.py + diffing.py
        └── sandbox/   docker_runner.py | subprocess_runner.py + patchapply.py + verify.py
```

```mermaid
stateDiagram-v2
    [*] --> QUEUED
    QUEUED --> SCANNING
    SCANNING --> NO_FINDINGS: 0 findings
    SCANNING --> PATCHING: findings > 0
    PATCHING --> FAILED_CLOSED: no safe template / syntax error
    PATCHING --> VERIFYING: unified diff ready
    VERIFYING --> VERIFIED_READY: compile + rescan + pytest pass
    VERIFYING --> PATCHING: fail & attempt <= 1 (1 retry with failure logs)
    VERIFYING --> FAILED_CLOSED: fail & retry cap exhausted
```

Every state transition is timestamped and persisted to the database, so `GET /api/scans/{job_id}` returns the full audit trail, baseline test run, per-attempt diffs, verification logs, and stage timings.

## API endpoints

| Endpoint | Purpose |
|---|---|
| `GET /health` | Runtime capabilities: service name (`PatchShield AI`), active sandbox mode, LLM vs fallback mode, `bandit`, `tree-sitter`, DB backend |
| `GET /api/samples` | Built-in vulnerable scenarios from `sample_vuln_repo/` with source code |
| `POST /api/scans/run` | Body: exactly one of `sample_id`, `code`, or `repo_path` (+ `wait`, default `true`; `wait: false` returns `job_id` for polling) |
| `GET /api/scans` | Recent persisted scan summaries |
| `GET /api/scans/{job_id}` | Full scan record, AST context slices, diffs, sandbox logs, and audit transitions |
| `GET /api/benchmarks` | Latest saved benchmark report (`benchmarks/benchmark_results.json`) |
| `POST /api/benchmarks/run` | Runs all 5 scenarios `repeats` times (default `3`) and saves `benchmarks/benchmark_results.json` & `benchmark_report.md` |

> **Security note:** `repo_path` reads a server-side filesystem directory, so it is **disabled by default** (`400`) unless `PATCHSHIELD_ALLOW_LOCAL_PATHS=1` is explicitly set for local development.

## Local setup & verification

### 1. Environment configuration

Copy `.env.example` to `.env` if you want to customize settings (all defaults work out of the box without any API keys):

- `DATABASE_URL`: PostgreSQL URL (defaults to local `sqlite:///patchshield.db`)
- `GEMINI_API_KEY` / `OPENAI_API_KEY`: Optional LLM keys (`GEMINI_MODEL=gemini-2.5-flash`, `OPENAI_MODEL=gpt-4o-mini`, `LLM_TIMEOUT=40`)
- `SANDBOX_MODE`: `auto` (default), `docker`, or `subprocess_isolated`
- `SANDBOX_DOCKER_IMAGE`: defaults to `patchshield-sandbox:latest`
- `SANDBOX_TIMEOUT`: defaults to `60` seconds
- `CORS_ORIGINS`: comma-separated origins (defaults to `*`)
- `PATCHSHIELD_ALLOW_LOCAL_PATHS`: set `1` locally to enable scanning arbitrary `repo_path` directories
- `VITE_API_URL` / `VITE_PROXY_TARGET`: frontend production API URL / Vite dev proxy target (`http://127.0.0.1:8000`)

### 2. Backend setup (Python 3.11+)

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
uvicorn backend.main:app --reload --port 8000
```

**macOS / Linux:**
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn backend.main:app --reload --port 8000
```

### 3. Frontend setup (Node 18+)

```bash
cd frontend
npm install
npm run dev      # http://localhost:5173 (proxies /api and /health to :8000)
```

For production static bundle verification:
```bash
cd frontend
npm run build    # outputs frontend/dist (also served automatically at / by FastAPI when present)
```

### 4. Running tests

```bash
# Backend unit + integration tests (17 tests: rules, tree-sitter slicing, diff applier, API, 1-retry cap, fail-closed, env scrubbing, SPA fallback)
pytest backend/tests -v

# Sample vulnerable repo baseline (6 functional tests pass; 13 security tests exist and fail before patching by design)
cd sample_vuln_repo
pytest -m "not security" -v
pytest -v
```

Optional Docker sandbox image (auto-detected when `SANDBOX_MODE=auto` and Docker daemon is reachable):
```bash
docker build -t patchshield-sandbox:latest backend/sandbox
```

## Cloud deployment (Render single web service)

PatchShield AI is preconfigured to deploy on **Render** as a single web service ([`render.yaml`](render.yaml)) with **zero required API keys**:

1. **Connect your repository on Render:**
   - In the Render Dashboard, choose **New → Blueprint** (or **New → Web Service**) and connect `RajaYuvateja/PatchShield_AI` (`main` branch).
   - Render reads [`render.yaml`](render.yaml) automatically:
     - **Build command:** `pip install -r backend/requirements.txt && npm --prefix frontend ci && npm --prefix frontend run build`
     - **Start command:** `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`
     - **Health check:** `/health`
     - **Default non-secret env vars:** `PYTHON_VERSION=3.12.3`, `NODE_VERSION=20.18.0`, `SANDBOX_MODE=subprocess_isolated`, `SANDBOX_TIMEOUT=60`, `CORS_ORIGINS=*`.
2. **How single-service serving works:**
   - The React/Vite frontend builds into `frontend/dist` with relative same-origin API paths (`VITE_API_URL` unset/`""`, so no `localhost` URL is baked in).
   - FastAPI serves `/health` and `/api/*`, serves `/assets/*` from `frontend/dist/assets`, and falls back to `frontend/dist/index.html` for frontend routes while keeping unknown `/api/*` paths returning `404`.
   - Because Render Python services have no Docker-in-Docker daemon, `SANDBOX_MODE=subprocess_isolated` runs verification inside an isolated temporary workspace with scrubbed environment variables and `rlimits`.
3. **Render Free Tier notes:**
   - Free web services **spin down after 15 minutes of inactivity** and take roughly **~1 minute to wake up** on the next incoming request (have your judges or demo viewer wait through the initial cold start, or open `/health` right before presenting).
   - Free instances use **ephemeral storage**: the local SQLite database (`patchshield.db`) and any re-generated benchmark files reset on redeploy or instance restart. To persist scan history across deploys, set `DATABASE_URL` to a managed PostgreSQL instance.
   - All built-in demo scenarios and benchmarks run without API keys (`fallback-template` mode); `GEMINI_API_KEY` or `OPENAI_API_KEY` can optionally be added in Render's Environment tab if you want live LLM patching.

> **Alternative deployments:** Multi-stage Docker / Railway ([`Dockerfile`](Dockerfile), [`railway.json`](railway.json)) for containerized single-service hosting, or split Vercel static frontend ([`frontend/vercel.json`](frontend/vercel.json) with `VITE_API_URL`) + Render API.

## Implemented vs. fallback / simulated behavior

| Component | Status & Honesty Notes |
|---|---|
| FastAPI pipeline, SQLite WAL / PostgreSQL persistence, 1-retry cap, `FAILED_CLOSED` | **Implemented & tested** (`17/17` backend tests passing). |
| Deterministic detection (`patchshield-rules` AST engine + `bandit` corroboration) | **Implemented & tested** across 6 vulnerability classes (`PF-SQLI`, `PF-CMDI`, `PF-HASH`, `PF-SECRET`, `PF-PATH`, `PF-DESER`). **`semgrep` is not integrated.** |
| Context slicing (`tree-sitter` + `ast-fallback` + `line-window`) | **Implemented & tested** (`tree-sitter` primary engine with `ast-fallback` and `line-window` fallbacks). |
| Diff applier & sandbox verification (`py_compile`, static re-scan, `pytest`) | **Implemented & tested**; strictly rejects context mismatches and path escapes. |
| `subprocess_isolated` sandbox | **Implemented & exercised.** Copies project to temp workspace, scrubs secrets (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `DATABASE_URL`) via minimal allow-list, isolates temp/home paths, enforces timeout. **POSIX adds `os.setsid` + `resource` `rlimits`; Windows runs without `rlimits` or network/filesystem namespaces.** |
| `docker` sandbox (`--network none`, 256 MB RAM, 1 CPU, PID limit, `--cap-drop ALL`) | **Implemented in `docker_runner.py` + `backend/sandbox/Dockerfile`, NOT exercised in this environment** (no Docker CLI/daemon installed on the test machine). |
| Live LLM patcher (`llm.py`: Gemini / OpenAI JSON schema + Pydantic) | **Implemented, NOT exercised in benchmark run** (no API key configured in test environment). |
| Fallback template patcher (`templates.py`) | **Implemented & exercised in benchmarks.** Covers SQLi, shell command injection, weak MD5/SHA-1 hashing, hardcoded secrets, and path traversal for recognized Python code shapes; unrecognized shapes fail closed. |
| Path-traversal attempt 1 (`replace("../", "")`) | **Intentionally bypassable first-attempt sanitizer** in fallback mode so the 1-retry self-correction loop (`attempt 1 fail -> attempt 2 realpath/commonpath`) is exercised deterministically. |
| Unsafe deserialization (`pickle.loads`) | **Intentionally has no drop-in safe template**, demonstrating deterministic `FAILED_CLOSED` behavior instead of emitting an unsafe or broken patch. |
| Password hashing & secret templates | `PF-HASH` uses PBKDF2-HMAC-SHA256 with an env-configurable global salt (`APP_PASSWORD_SALT`, default demo value); production systems should use per-user random salts (`bcrypt`/`argon2`). `PF-SECRET` reads `os.environ` with a per-process `secrets.token_hex(32)` fallback. |

## Verified benchmark results

Measured via `backend.benchmarks.run_benchmarks` on the bundled `sample_vuln_repo` (`2026-12-16T06:54:46.578164+00:00`, 3 repeats per sample, `subprocess_isolated` sandbox on Windows 11 / Python 3.13.7, `fallback-template` synthesis). Raw JSON: [`benchmarks/benchmark_results.json`](benchmarks/benchmark_results.json); Markdown summary: [`benchmarks/benchmark_report.md`](benchmarks/benchmark_report.md).

- **Samples:** 5 — **matched expected outcome:** **5/5**
- **VERIFIED_READY:** 4 — **FAILED_CLOSED:** 1 — **single retry used:** 1 (`path-traversal`)
- **Source repo never modified:** `True`
- **Median end-to-end latency:** `4913.0 ms`

| Sample | CWE | Status (expected) | Attempts | Median ms | Rule re-scan | Tests (before -> after) | Fail-closed |
|---|---|---|---|---|---|---|---|
| `sqli` | CWE-89 | `VERIFIED_READY` (`VERIFIED_READY`) | 1 | 3397.5 | pass | 6p/3f -> 9p/0f | no |
| `cmdi` | CWE-78 | `VERIFIED_READY` (`VERIFIED_READY`) | 1 | 5337.6 | pass | 8p/1f -> 9p/0f | no |
| `secrets-hash` | CWE-798 / CWE-327 | `VERIFIED_READY` (`VERIFIED_READY`) | 1 | 4913.0 | pass | 6p/2f -> 8p/0f | no |
| `path-traversal` | CWE-22 | `VERIFIED_READY` (`VERIFIED_READY`) | 2 | 6796.5 | pass | 9p/1f -> 10p/0f | no |
| `unsafe-deserialization` | CWE-502 | `FAILED_CLOSED` (`FAILED_CLOSED`) | 1 | 2278.2 | n/a | 6p/1f -> n/a | yes |

*Note: On Windows `cmd.exe`, `;` and `$(...)` payloads in `test_sec_cmdi.py` do not split commands while `&&` does (hence `8p/1f` baseline before patching vs `9p/0f` after); similarly `....//` and `/etc/passwd` do not leak `secret.txt` on Windows before patching while `../secret.txt` does (`9p/1f -> 10p/0f`). On POSIX `/bin/sh`, additional payloads fail at baseline.*

## AI tools & open-source libraries disclosure

- **AI tools used during development:** Anthropic Claude (initial scaffold generation/review) and Google Gemini / Antigravity (full repository audit, cross-platform Windows/POSIX sandbox and Bandit path fixes, Tree-sitter slicing bug fix, unit test expansion, frontend integration, deployment config, branding alignment, and verification). At runtime, external LLM API calls (Gemini or OpenAI) occur **only** when `GEMINI_API_KEY` or `OPENAI_API_KEY` is explicitly configured; the default benchmark and demo path runs offline using deterministic templates.
- **Open-source libraries:**
  - **Backend:** FastAPI, Uvicorn, Pydantic, SQLAlchemy, httpx, pytest, Bandit, tree-sitter, tree-sitter-python
  - **Frontend:** React, React DOM, Vite, Tailwind CSS, PostCSS, Autoprefixer
