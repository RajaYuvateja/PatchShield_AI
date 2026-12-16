"""Scan orchestration: built-in rules + bandit corroboration + AST context slices."""
import json
import subprocess
import sys
from pathlib import Path

from .context import slice_context, engine_name
from .rules import Finding, RULES, scan_source

BANDIT_MAP = {
    "PF-SQLI": {"B608"}, "PF-CMDI": {"B602", "B604", "B605", "B609"},
    "PF-HASH": {"B303", "B324"}, "PF-SECRET": {"B105", "B106", "B107"}, "PF-DESER": {"B301", "B302"},
}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "tests", "test"}


def bandit_available():
    try:
        r = subprocess.run([sys.executable, "-m", "bandit", "--version"], capture_output=True, timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def run_bandit(root: Path, files, python=None, runner=None, ws=None):
    """Return list of bandit result dicts (relative filenames). Parse-only; never executes target code."""
    if not files:
        return []
    argv = [python or sys.executable, "-m", "bandit", "-f", "json", "-q", *files]
    try:
        if runner is not None:
            r = runner.run(ws, argv, timeout=40)
            out = r.stdout
        else:
            out = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=40).stdout
        data = json.loads(out or "{}")
    except Exception:
        return None
    res = []
    root_resolved = Path(root).resolve()
    for item in data.get("results", []):
        fn = item["filename"]
        if fn.startswith("./") or fn.startswith(".\\"):
            fn = fn[2:]
        try:
            p = Path(fn)
            fn = p.resolve().relative_to(root_resolved).as_posix() if p.is_absolute() else p.as_posix()
        except ValueError:
            fn = Path(fn).as_posix()
        res.append({"file": fn, "line": item["line_number"], "id": item["test_id"], "severity": item["issue_severity"],
                    "text": item["issue_text"]})
    return res


def list_py_files(root: Path):
    out = []
    for p in sorted(Path(root).rglob("*.py")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]) or p.name.startswith("test_") or p.name == "conftest.py":
            continue
        out.append(rel.as_posix())
    return out


def scan_project(root: Path, files=None):
    """-> (findings, slices, meta). `slices` maps slice_id -> context dict."""
    root = Path(root)
    files = [Path(f).as_posix() for f in files] if files else list_py_files(root)
    findings, slices = [], {}
    bandit = run_bandit(root, files)
    for rel in files:
        src = (root / rel).read_text(encoding="utf-8", errors="replace")
        for f in scan_source(src, rel):
            ctx = slice_context(src, f.line)
            sid = f"{rel}:{ctx['start']}-{ctx['end']}"
            f.slice_id = sid
            slices.setdefault(sid, {**ctx, "file": rel})
            ids = BANDIT_MAP.get(f.rule_id, set())
            f.corroborated_by = sorted({f"bandit:{b['id']}" for b in (bandit or [])
                                        if b["file"] == rel and b["id"] in ids and ctx["start"] <= b["line"] <= ctx["end"]})
            findings.append(f)
    known = set().union(*BANDIT_MAP.values())
    for b in bandit or []:
        if b["id"] in known or b["severity"] == "LOW" or b["file"] not in files:
            continue
        findings.append(Finding(f"BANDIT-{b['id']}", b["text"], "n/a", "n/a", b["severity"], b["file"], b["line"], b["line"],
                                b["text"], "", engine="bandit", corroborated_by=[], slice_id=""))
    meta = {"engines": ["patchshield-rules"] + (["bandit"] if bandit is not None else []),
            "context_engine": engine_name(), "files_scanned": files}
    return findings, slices, meta


def rescan_source(source: str, rel: str):
    return scan_source(source, rel)
