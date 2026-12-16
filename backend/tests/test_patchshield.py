import os
import pytest
from fastapi.testclient import TestClient

from backend import config, db, samples
from backend.analyzer.context import engine_name, slice_context
from backend.analyzer.engine import scan_project
from backend.analyzer.rules import scan_source
from backend.patcher.diffing import make_diff
from backend.patcher.synth import PatchResult
from backend.sandbox.patchapply import PatchError, apply_diff
from backend.sandbox.subprocess_runner import SubprocessSandbox
from backend.main import app


@pytest.fixture(scope="module")
def client():
    db.init_db()
    with TestClient(app) as c:
        yield c


def test_rules_detect_each_class():
    findings, slices, meta = scan_project(config.SAMPLE_REPO)
    by_rule = {f.rule_id: f for f in findings}
    assert set(by_rule) == {"PF-SECRET", "PF-HASH", "PF-SQLI", "PF-CMDI", "PF-PATH", "PF-DESER"}
    assert by_rule["PF-SECRET"].file == "app/auth.py" and by_rule["PF-SECRET"].line == 4
    assert by_rule["PF-HASH"].file == "app/auth.py" and by_rule["PF-HASH"].line == 8
    assert by_rule["PF-SQLI"].file == "app/db.py" and by_rule["PF-SQLI"].line == 16
    assert by_rule["PF-CMDI"].file == "app/runner.py" and by_rule["PF-CMDI"].line == 6
    assert by_rule["PF-PATH"].file == "app/files.py" and by_rule["PF-PATH"].line == 9
    assert by_rule["PF-DESER"].file == "app/session.py" and by_rule["PF-DESER"].line == 10
    assert by_rule["PF-SQLI"].cwe == "CWE-89"
    assert "bandit:B608" in by_rule["PF-SQLI"].corroborated_by
    assert "bandit:B602" in by_rule["PF-CMDI"].corroborated_by
    assert all(f.slice_id in slices for f in findings)
    assert meta["context_engine"] == "tree-sitter"


def test_tree_sitter_context_slicing(monkeypatch):
    from backend.analyzer import context

    assert engine_name() == "tree-sitter"
    src = (
        "import os\n"
        "from pathlib import Path\n\n"
        "SECRET_KEY = 'hardcoded123'\n\n"
        "@staticmethod\n"
        "def helper(x):\n"
        "    return x + 1\n"
    )
    stmt_ctx = slice_context(src, 4)
    assert stmt_ctx["engine"] == "tree-sitter"
    assert stmt_ctx["kind"] == "statement"
    assert stmt_ctx["start"] == 4 and stmt_ctx["end"] == 4
    assert stmt_ctx["imports"] == ["import os", "from pathlib import Path"]

    fn_ctx = slice_context(src, 8)
    assert fn_ctx["engine"] == "tree-sitter"
    assert fn_ctx["kind"] == "function"
    assert fn_ctx["start"] == 6 and fn_ctx["end"] == 8
    assert "@staticmethod" in fn_ctx["code"]

    win_ctx = slice_context("\n\nx = 1\n", 1)
    assert win_ctx["engine"] == "line-window"
    assert win_ctx["kind"] == "line-window"

    monkeypatch.setattr(context, "_PARSER", None)
    assert context.engine_name() == "ast-fallback"
    ast_ctx = slice_context(src, 8)
    assert ast_ctx["engine"] == "ast-fallback"
    assert ast_ctx["start"] == 6 and ast_ctx["end"] == 8


def test_rules_ignore_safe_code():
    safe = 'def f(c, u):\n    return c.execute("SELECT 1 WHERE a = ?", (u,)).fetchall()\n'
    assert scan_source(safe, "s.py") == []


def test_patch_apply_rejects_context_mismatch(tmp_path):
    (tmp_path / "x.py").write_text("a = 1\n")
    with pytest.raises(PatchError):
        apply_diff(tmp_path, "--- a/x.py\n+++ b/x.py\n@@ -1,1 +1,1 @@\n-b = 2\n+b = 3\n")


def test_patch_apply_blocks_path_escape(tmp_path):
    with pytest.raises(PatchError):
        apply_diff(tmp_path, "--- a/../x.py\n+++ b/../x.py\n@@ -1,1 +1,1 @@\n-a\n+b\n")


def test_health(client):
    assert app.title == "PatchShield AI"
    j = client.get("/health").json()
    assert j["status"] == "ok" and j["service"] == "PatchShield AI"
    assert j["sandbox"]["active_mode"] in ("docker", "subprocess_isolated")


@pytest.mark.parametrize("sid", [s["id"] for s in samples.SAMPLES])
def test_sample_pipeline_matches_expected(client, sid):
    s = samples.get(sid)
    r = client.post("/api/scans/run", json={"sample_id": sid}).json()
    assert r["status"] == s["expected_status"]
    assert len(r["attempts"]) == s["expected_attempts"] <= 2      # 1-retry cap
    assert r["source_untouched"] is True                           # never auto-applied
    states = [t["state"] for t in r["transitions"]]
    assert states[0] == "QUEUED" and states[-1] == r["status"]
    if r["status"] == "VERIFIED_READY":
        assert r["final_diff"] and r["before_after"]
    persisted = client.get(f"/api/scans/{r['job_id']}").json()
    assert persisted["status"] == r["status"]


def test_retry_cap_is_one(client):
    r = client.post("/api/scans/run", json={"sample_id": "path-traversal"}).json()
    assert [a["verification"]["passed"] for a in r["attempts"]] == [False, True]


def test_snippet_mode_and_validation(client):
    code = 'import hashlib\n\ndef h(p):\n    return hashlib.md5(p.encode()).hexdigest()\n'
    r = client.post("/api/scans/run", json={"code": code}).json()
    assert r["status"] == "VERIFIED_READY" and "pbkdf2" in r["final_diff"]
    assert client.post("/api/scans/run", json={}).status_code == 422
    assert client.post("/api/scans/run", json={"repo_path": "/tmp"}).status_code == 400
    assert client.post("/api/scans/run", json={"sample_id": "nope"}).status_code == 404


def test_async_mode_and_history(client):
    import time

    j = client.post("/api/scans/run", json={"sample_id": "sqli", "wait": False}).json()
    assert j["status"] == "QUEUED"
    assert any(x["job_id"] == j["job_id"] for x in client.get("/api/scans").json()["scans"])
    for _ in range(100):
        cur = client.get(f"/api/scans/{j['job_id']}").json()
        if cur["status"] in ("VERIFIED_READY", "FAILED_CLOSED", "NO_FINDINGS"):
            assert cur["status"] == "VERIFIED_READY"
            return
        time.sleep(0.1)
    pytest.fail("async scan did not reach terminal state in time")


def test_retry_cap_exhausted_fails_closed(client, monkeypatch):
    """When two consecutive verified attempts fail, pipeline caps at 1 retry and transitions to FAILED_CLOSED."""
    from backend import pipeline

    orig = (config.SAMPLE_REPO / "app/db.py").read_text(encoding="utf-8")
    broken = orig.replace('return conn.execute(query).fetchall()', 'return conn.execute("SELECT 1").fetchall()')
    bad_diff = make_diff({"app/db.py": orig}, {"app/db.py": broken})

    def always_bad_patch(root, findings, slices, attempt, feedback=""):
        return PatchResult(
            ok=True,
            diff=bad_diff,
            files_after={"app/db.py": broken},
            explanation=[f"bad attempt {attempt}"],
            mode="fallback-template",
        )

    monkeypatch.setattr(pipeline, "synthesize", always_bad_patch)
    r = client.post("/api/scans/run", json={"sample_id": "sqli"}).json()
    assert r["status"] == "FAILED_CLOSED"
    assert r["fail_closed"] is True
    assert len(r["attempts"]) == 2
    assert [a["verification"]["passed"] for a in r["attempts"]] == [False, False]
    assert "final_diff" not in r
    assert r["source_untouched"] is True
    states = [t["state"] for t in r["transitions"]]
    assert states == ["QUEUED", "SCANNING", "PATCHING", "VERIFYING", "PATCHING", "VERIFYING", "FAILED_CLOSED"]


def test_subprocess_sandbox_scrubs_secrets(monkeypatch, tmp_path):
    monkeypatch.setenv("GEMINI_API_KEY", "secret-gemini-value")
    monkeypatch.setenv("OPENAI_API_KEY", "secret-openai-value")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@host/db")
    runner = SubprocessSandbox()
    ws = runner.prepare(tmp_path)
    try:
        res = runner.run(ws, [runner.python, "-c", "import os; print(os.getenv('GEMINI_API_KEY'), os.getenv('OPENAI_API_KEY'), os.getenv('DATABASE_URL'))"])
        assert res.returncode == 0
        assert res.stdout.strip() == "None None None"
    finally:
        runner.cleanup(ws)


def test_spa_static_serving_and_api_404(client):
    assert client.get("/api/does-not-exist").status_code == 404
    dist = config.ROOT / "frontend" / "dist"
    if dist.is_dir():
        root = client.get("/")
        assert root.status_code == 200 and "<title>PatchShield AI</title>" in root.text
        spa = client.get("/scans/example-route")
        assert spa.status_code == 200 and "<title>PatchShield AI</title>" in spa.text
        assets = list((dist / "assets").glob("*.js"))
        assert assets
        js = client.get(f"/assets/{assets[0].name}")
        assert js.status_code == 200
