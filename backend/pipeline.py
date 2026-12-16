r"""Verify-before-merge pipeline + job state machine.

QUEUED -> SCANNING -> PATCHING -> VERIFYING -> VERIFIED_READY
                          ^___ at most ONE retry ___|  \-> FAILED_CLOSED (also: no template / cap exhausted)
(NO_FINDINGS is an extra terminal state when the scanner reports nothing.)
The source repository is NEVER modified: VERIFIED_READY means "a verified diff is ready for human review/merge".
"""
import hashlib
import shutil
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import config, db, samples
from .analyzer.engine import scan_project
from .analyzer.context import engine_name
from .patcher import llm
from .patcher.synth import synthesize
from .sandbox import capabilities, get_runner
from .sandbox.verify import baseline, verify

STATES = ["QUEUED", "SCANNING", "PATCHING", "VERIFYING", "VERIFIED_READY", "FAILED_CLOSED", "NO_FINDINGS"]
TERMINAL = {"VERIFIED_READY", "FAILED_CLOSED", "NO_FINDINGS"}


def _hash_tree(root: Path):
    h = {}
    for p in sorted(root.rglob("*.py")):
        if "__pycache__" not in p.parts:
            h[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return h


def _label(req):
    if req.get("sample_id"):
        return f"sample:{req['sample_id']}"
    if req.get("repo_path"):
        return f"path:{req['repo_path']}"
    return "snippet"


def validate(req: dict):
    if req.get("repo_path"):
        if not config.ALLOW_LOCAL_PATHS:
            raise ValueError("repo_path is disabled; set PATCHSHIELD_ALLOW_LOCAL_PATHS=1 (local use only)")
        if not Path(req["repo_path"]).expanduser().is_dir():
            raise ValueError(f"not a directory: {req['repo_path']}")


def create_job(req: dict) -> str:
    validate(req)
    jid = uuid.uuid4().hex[:12]
    res = {"job_id": jid, "status": "QUEUED", "source": _label(req), "transitions": [], "audit_log": [], "attempts": [],
           "findings": [], "context_slices": [], "timings": {}, "mode": {}}
    _tr(res, "QUEUED", "job accepted")
    db.save(jid, "QUEUED", res, res["source"])
    return jid


def _tr(res, state, detail=""):
    res["status"] = state
    res["transitions"].append({"state": state, "at": datetime.now(timezone.utc).isoformat(), "detail": detail})
    res["audit_log"].append(f"[{state}] {detail}")


def run_async(job_id, req):
    threading.Thread(target=execute_job, args=(job_id, req), daemon=True).start()


def _resolve(req):
    """-> (project_root, files|None, targets, require_green, cleanup_dir)"""
    if req.get("sample_id"):
        s = samples.get(req["sample_id"])
        if not s:
            raise ValueError(f"unknown sample_id '{req['sample_id']}'")
        return config.SAMPLE_REPO, [s["file"]], s["tests"], True, None
    if req.get("code"):
        d = Path(tempfile.mkdtemp(prefix="patchshield_snip_"))
        (d / "snippet.py").write_text(req["code"].rstrip("\n") + "\n", encoding="utf-8")
        return d, ["snippet.py"], [], False, d
    if req.get("repo_path"):
        if not config.ALLOW_LOCAL_PATHS:
            raise ValueError("repo_path is disabled; set PATCHSHIELD_ALLOW_LOCAL_PATHS=1 (local use only)")
        p = Path(req["repo_path"]).expanduser().resolve()
        if not p.is_dir():
            raise ValueError(f"not a directory: {p}")
        return p, None, [], False, None
    raise ValueError("provide one of: sample_id, code, repo_path")


def execute_job(job_id: str, req: dict) -> dict:
    res = db.load(job_id)
    t_all = time.perf_counter()
    cleanup = None
    ms = lambda t: round((time.perf_counter() - t) * 1000, 1)
    try:
        root, files, targets, green, cleanup = _resolve(req)
        runner = get_runner()
        prov = llm.provider()
        res["mode"] = {"sandbox_mode": runner.mode, "sandbox": runner.describe(), "llm_configured": bool(prov),
                       "llm_provider": prov, "patch_mode": f"llm:{prov}" if prov else "fallback-template",
                       "max_retries": config.MAX_RETRIES, "context_engine": engine_name()}
        before_hash = _hash_tree(root) if root != cleanup else {}
        # ---- SCANNING
        _tr(res, "SCANNING", f"deterministic scan of {files or 'all .py files'}")
        db.save(job_id, "SCANNING", res)
        t = time.perf_counter()
        findings, slices, meta = scan_project(root, files)
        res["timings"]["scan_ms"] = ms(t)
        fd = [f.to_dict() for f in findings]
        res["findings"] = fd
        res["context_slices"] = [{"slice_id": k, **v} for k, v in slices.items()]
        res["scan_meta"] = meta
        res["audit_log"].append(f"scan: {len(fd)} finding(s) via {meta['engines']}; context via {meta['context_engine']}")
        if not fd:
            _tr(res, "NO_FINDINGS", "scanner reported nothing to patch")
            return _finish(res, job_id, t_all, root, before_hash, cleanup)
        # baseline
        t = time.perf_counter()
        base = baseline(runner, root, targets)
        res["baseline"] = base
        res["audit_log"].append(f"baseline tests (pre-patch): {base['tests']['passed']} passed, {base['tests']['failed']} failed")
        res["timings"]["baseline_ms"] = ms(t)
        expected = [(f["file"], f["rule_id"]) for f in fd if f["slice_id"]]
        base_failed = set(base["tests"]["failed_tests"])
        attempt, feedback, patch_ms, verify_ms = 1, "", 0.0, 0.0
        while True:
            _tr(res, "PATCHING", f"attempt {attempt}/{1 + config.MAX_RETRIES}" + (" (self-correction retry)" if attempt > 1 else ""))
            db.save(job_id, "PATCHING", res)
            t = time.perf_counter()
            p = synthesize(root, fd, slices, attempt, feedback)
            patch_ms += ms(t) - 0
            rec = {"attempt": attempt, "patch_mode": p.mode, "explanation": p.explanation, "notes": p.notes,
                   "regression_assertions": p.regression_assertions, "diff": p.diff, "synthesis_ok": p.ok, "error": p.error}
            res["attempts"].append(rec)
            res["mode"]["patch_mode"] = p.mode
            if not p.ok:
                res["audit_log"].append(f"patch synthesis failed: {p.error}")
                _tr(res, "FAILED_CLOSED", p.error + " - nothing applied")
                break
            _tr(res, "VERIFYING", f"sandbox={runner.mode}: apply diff, compile, static re-scan, pytest")
            db.save(job_id, "VERIFYING", res)
            t = time.perf_counter()
            v = verify(runner, root, p.diff, expected, targets, green, base_failed)
            verify_ms += ms(t)
            rec["verification"] = v
            res["files_after"] = p.files_after
            res["audit_log"].append(f"attempt {attempt}: checks={v['checks']}")
            if v["passed"]:
                _tr(res, "VERIFIED_READY", f"verified on attempt {attempt}; diff NOT auto-applied (human merge)")
                break
            if attempt <= config.MAX_RETRIES:
                feedback = v["failure_feedback"]
                res["audit_log"].append("verification failed; feeding failure output back for the single allowed retry")
                attempt += 1
                continue
            _tr(res, "FAILED_CLOSED", f"verification failed after {attempt} attempts (retry cap reached); unverified fix discarded")
            break
        res["timings"]["patch_ms"], res["timings"]["verify_ms"] = round(patch_ms, 1), round(verify_ms, 1)
        return _finish(res, job_id, t_all, root, before_hash, cleanup)
    except Exception as e:  # never leave a job dangling; failing closed is always safe
        res["audit_log"].append(f"internal error: {type(e).__name__}: {e}")
        _tr(res, "FAILED_CLOSED", f"internal error: {e}")
        res["timings"]["total_ms"] = round((time.perf_counter() - t_all) * 1000, 1)
        db.save(job_id, "FAILED_CLOSED", res)
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)
        return res


def _finish(res, job_id, t_all, root, before_hash, cleanup):
    last = res["attempts"][-1] if res["attempts"] else None
    final = res["status"]
    files_before = {}
    for rel in (res.get("files_after") or {}):
        files_before[rel] = (Path(root) / rel).read_text(encoding="utf-8")
    res["before_after"] = {rel: {"before": files_before.get(rel, ""), "after": after}
                           for rel, after in (res.pop("files_after", None) or {}).items()}
    if final == "VERIFIED_READY" and last:
        res["final_diff"] = last["diff"]
    res["source_untouched"] = (_hash_tree(root) == before_hash) if before_hash else True
    res["timings"]["total_ms"] = round((time.perf_counter() - t_all) * 1000, 1)
    res["fail_closed"] = final == "FAILED_CLOSED"
    res["message"] = {"VERIFIED_READY": "Verified patch ready for human review. Source repo was not modified.",
                      "FAILED_CLOSED": "No verified fix. Nothing was applied (fail-closed).",
                      "NO_FINDINGS": "No findings."}.get(final, "")
    db.save(job_id, final, res)
    if cleanup:
        shutil.rmtree(cleanup, ignore_errors=True)
    return res


def run_sync(req: dict) -> dict:
    jid = create_job(req)
    return execute_job(jid, req)
