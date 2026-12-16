import json
import statistics
import time
from datetime import datetime, timezone

from . import config, samples
from .pipeline import run_sync
from .sandbox import capabilities
from .patcher import llm


def run_benchmarks(repeats: int = 3, write: bool = True) -> dict:
    t0 = time.perf_counter()
    rows = []
    for s in samples.SAMPLES:
        runs = [run_sync({"sample_id": s["id"]}) for _ in range(max(1, repeats))]
        last = runs[-1]
        lat = [r["timings"]["total_ms"] for r in runs]
        att = last["attempts"][-1] if last["attempts"] else {}
        ver = att.get("verification") or {}
        checks = ver.get("checks", {})
        base = last.get("baseline", {}).get("tests", {})
        rows.append({
            "sample_id": s["id"], "cwe": s["cwe"], "findings": len(last["findings"]),
            "status": last["status"], "expected_status": s["expected_status"],
            "matches_expected": last["status"] == s["expected_status"] and len(last["attempts"]) == s["expected_attempts"],
            "attempts": len(last["attempts"]), "patch_mode": last["mode"].get("patch_mode"),
            "latency_ms": {"median": round(statistics.median(lat), 1), "min": min(lat), "max": max(lat)},
            "stage_ms": {k: last["timings"].get(k) for k in ("scan_ms", "baseline_ms", "patch_ms", "verify_ms")},
            "rule_pass": checks.get("static_rescan_clean"), "test_pass": checks.get("tests_pass"),
            "baseline_tests": {"passed": base.get("passed"), "failed": base.get("failed")},
            "after_tests": {"passed": ver.get("tests", {}).get("passed"), "failed": ver.get("tests", {}).get("failed")},
            "fail_closed": last["status"] == "FAILED_CLOSED", "source_untouched": last.get("source_untouched"),
        })
    n = len(rows)
    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(), "repeats": repeats,
        "environment": {"sandbox": capabilities(), "llm_provider": llm.provider() or "none (fallback-template)"},
        "summary": {
            "samples": n, "matched_expected": sum(r["matches_expected"] for r in rows),
            "verified_ready": sum(r["status"] == "VERIFIED_READY" for r in rows),
            "failed_closed": sum(r["status"] == "FAILED_CLOSED" for r in rows),
            "retry_used": sum(r["attempts"] > 1 for r in rows),
            "source_never_modified": all(r["source_untouched"] for r in rows),
            "median_latency_ms": round(statistics.median(r["latency_ms"]["median"] for r in rows), 1),
            "total_wall_ms": round((time.perf_counter() - t0) * 1000, 1)},
        "results": rows}
    out["markdown"] = to_markdown(out)
    if write:
        config.BENCH_DIR.mkdir(exist_ok=True)
        (config.BENCH_DIR / "benchmark_results.json").write_text(json.dumps({k: v for k, v in out.items() if k != "markdown"}, indent=2))
        (config.BENCH_DIR / "benchmark_report.md").write_text(out["markdown"])
    return out


def to_markdown(o):
    s, env = o["summary"], o["environment"]
    L = ["# PatchShield AI Benchmark Report", "",
         f"Generated: {o['generated_at']}  ",
         f"Sandbox: `{env['sandbox']['active_mode']}` | Patch synthesis: `{env['llm_provider']}` | Repeats per sample: {o['repeats']}", "",
         "## Summary", "",
         f"- Samples: **{s['samples']}**, matched expected outcome: **{s['matched_expected']}/{s['samples']}**",
         f"- VERIFIED_READY: **{s['verified_ready']}**, FAILED_CLOSED: **{s['failed_closed']}**, used the single retry: **{s['retry_used']}**",
         f"- Source repo never modified: **{s['source_never_modified']}**",
         f"- Median end-to-end latency: **{s['median_latency_ms']} ms**", "",
         "## Per-sample results", "",
         "| Sample | CWE | Status (expected) | Attempts | Median ms | Rule re-scan | Tests (before -> after) | Fail-closed |",
         "|---|---|---|---|---|---|---|---|"]
    for r in o["results"]:
        b, a = r["baseline_tests"], r["after_tests"]
        rp = {True: "pass", False: "fail", None: "n/a"}[r["rule_pass"]]
        tp = f"{b['passed']}p/{b['failed']}f -> " + (f"{a['passed']}p/{a['failed']}f" if a["passed"] is not None else "n/a")
        L.append(f"| {r['sample_id']} | {r['cwe']} | {r['status']} ({r['expected_status']}) | {r['attempts']} | "
                 f"{r['latency_ms']['median']} | {rp} | {tp} | {'yes' if r['fail_closed'] else 'no'} |")
    L += ["", "Notes: `n/a` means verification never ran (no patch could be synthesised, so the job failed closed). "
          "Baseline security tests are expected to FAIL on the vulnerable code."]
    return "\n".join(L) + "\n"
