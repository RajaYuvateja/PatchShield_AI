"""Verification: apply diff in a throw-away workspace, compile, static re-scan, run pytest."""
import re
from pathlib import Path

from .. import config
from ..analyzer.engine import BANDIT_MAP, run_bandit
from ..analyzer.rules import scan_source
from .patchapply import PatchError, apply_diff

_SUMMARY = {k: re.compile(rf"(\d+) {k}") for k in ("passed", "failed", "error")}


def parse_pytest(out: str):
    counts = {k: int((m.group(1) if (m := rx.search(out)) else 0)) for k, rx in _SUMMARY.items()}
    failed = sorted({l.split(" - ")[0].strip()[7:] for l in out.splitlines() if l.startswith(("FAILED ", "ERROR "))})
    return {**counts, "failed_tests": failed}


def run_tests(runner, ws, targets, timeout):
    argv = [runner.python, "-m", "pytest", "-q", "-rfE", "-p", "no:cacheprovider", "--no-header", *(targets or [])]
    r = runner.run(ws, argv, timeout=timeout)
    has_suite = "no tests ran" not in r.stdout and r.returncode != 5
    return r, {**parse_pytest(r.stdout), "ran": has_suite, "returncode": r.returncode, "timed_out": r.timed_out}


def baseline(runner, project: Path, targets):
    ws = runner.prepare(project)
    try:
        r, summary = run_tests(runner, ws, targets, config.SANDBOX_TIMEOUT)
        return {"tests": summary, "log": r.to_dict()}
    finally:
        runner.cleanup(ws)


def verify(runner, project: Path, diff: str, expected: list, targets, require_green: bool, base_failed: set):
    """expected: list of (file, rule_id) that must disappear. Returns dict with `passed`, `checks`, `logs`, `failure_feedback`."""
    ws = runner.prepare(project)
    checks, logs, fb = {}, [], []
    try:
        try:
            touched = apply_diff(ws, diff)
            checks["diff_applies"] = True
        except PatchError as e:
            return {"passed": False, "checks": {"diff_applies": False}, "logs": [], "failure_feedback": f"Diff failed to apply: {e}"}
        # 1. compile
        r = runner.run(ws, [runner.python, "-m", "py_compile", *touched], timeout=30)
        checks["compiles"] = r.returncode == 0
        logs.append(r.to_dict())
        if not checks["compiles"]:
            fb.append("py_compile failed:\n" + r.stderr[-800:])
        # 2. static re-scan (built-in rules + bandit executed inside the sandbox)
        norm_expected = {(Path(f).as_posix(), rid) for f, rid in expected}
        remaining = []
        for rel in touched:
            rel_posix = Path(rel).as_posix()
            src = (Path(ws) / rel).read_text(encoding="utf-8")
            remaining += [f for f in scan_source(src, rel_posix) if (rel_posix, f.rule_id) in norm_expected]
        bandit = run_bandit(Path(ws), touched, python=runner.python, runner=runner, ws=ws)
        bandit_left = []
        if bandit is not None:
            want = {(f, b) for f, rid in norm_expected for b in BANDIT_MAP.get(rid, ())}
            bandit_left = [b for b in bandit if (b["file"], b["id"]) in want]
        checks["static_rescan_clean"] = not remaining and not bandit_left
        logs.append({"command": "static re-scan (patchshield-rules + bandit)", "returncode": 0 if checks["static_rescan_clean"] else 1,
                     "stdout": "\n".join([f"STILL PRESENT {f.rule_id} {f.file}:{f.line} {f.snippet}" for f in remaining] +
                                         [f"bandit {b['id']} {b['file']}:{b['line']} {b['text']}" for b in bandit_left]) or
                               "clean: targeted findings no longer reported", "stderr": "", "duration_ms": 0, "timed_out": False})
        if not checks["static_rescan_clean"]:
            fb.append("Static re-scan still reports: " + ", ".join(sorted({f.rule_id + "@" + f.file for f in remaining} |
                                                                          {"bandit:" + b["id"] for b in bandit_left})))
        # 3. tests
        r, t = run_tests(runner, ws, targets, config.SANDBOX_TIMEOUT)
        logs.append(r.to_dict())
        if require_green:
            checks["tests_pass"] = t["ran"] and t["failed"] == 0 and t["error"] == 0 and r.returncode == 0
        else:  # custom repo: no regression versus baseline
            checks["tests_pass"] = (not t["ran"]) or set(t["failed_tests"]) <= base_failed
        if not checks["tests_pass"]:
            detail = "\n".join(part for part in (r.stdout[-1500:], r.stderr[-800:]) if part)
            fb.append("pytest failures after patch:\n" + detail)
        return {"passed": all(checks.values()), "checks": checks, "tests": t, "logs": logs,
                "failure_feedback": "\n\n".join(fb)}
    finally:
        runner.cleanup(ws)
