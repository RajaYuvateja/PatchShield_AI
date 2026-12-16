# PatchShield AI Benchmark Report

Generated: 2026-12-16T06:54:46.578164+00:00  
Sandbox: `subprocess_isolated` | Patch synthesis: `none (fallback-template)` | Repeats per sample: 3

## Summary

- Samples: **5**, matched expected outcome: **5/5**
- VERIFIED_READY: **4**, FAILED_CLOSED: **1**, used the single retry: **1**
- Source repo never modified: **True**
- Median end-to-end latency: **4913.0 ms**

## Per-sample results

| Sample | CWE | Status (expected) | Attempts | Median ms | Rule re-scan | Tests (before -> after) | Fail-closed |
|---|---|---|---|---|---|---|---|
| sqli | CWE-89 | VERIFIED_READY (VERIFIED_READY) | 1 | 3397.5 | pass | 6p/3f -> 9p/0f | no |
| cmdi | CWE-78 | VERIFIED_READY (VERIFIED_READY) | 1 | 5337.6 | pass | 8p/1f -> 9p/0f | no |
| secrets-hash | CWE-798 / CWE-327 | VERIFIED_READY (VERIFIED_READY) | 1 | 4913.0 | pass | 6p/2f -> 8p/0f | no |
| path-traversal | CWE-22 | VERIFIED_READY (VERIFIED_READY) | 2 | 6796.5 | pass | 9p/1f -> 10p/0f | no |
| unsafe-deserialization | CWE-502 | FAILED_CLOSED (FAILED_CLOSED) | 1 | 2278.2 | n/a | 6p/1f -> n/a | yes |

Notes: `n/a` means verification never ran (no patch could be synthesised, so the job failed closed). Baseline security tests are expected to FAIL on the vulnerable code.
