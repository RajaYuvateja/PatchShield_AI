from . import config

_T = "tests/test_functional.py"
SAMPLES = [
    {"id": "sqli", "title": "SQL injection (string-built query)", "cwe": "CWE-89", "file": "app/db.py",
     "tests": [_T, "tests/test_sec_sqli.py"], "expected_status": "VERIFIED_READY", "expected_attempts": 1},
    {"id": "cmdi", "title": "OS command injection (shell=True)", "cwe": "CWE-78", "file": "app/runner.py",
     "tests": [_T, "tests/test_sec_cmdi.py"], "expected_status": "VERIFIED_READY", "expected_attempts": 1},
    {"id": "secrets-hash", "title": "Hardcoded secret + weak MD5 password hash", "cwe": "CWE-798 / CWE-327", "file": "app/auth.py",
     "tests": [_T, "tests/test_sec_auth.py"], "expected_status": "VERIFIED_READY", "expected_attempts": 1},
    {"id": "path-traversal", "title": "Path traversal (first fix is bypassable -> exercises the retry)", "cwe": "CWE-22",
     "file": "app/files.py", "tests": [_T, "tests/test_sec_path.py"], "expected_status": "VERIFIED_READY", "expected_attempts": 2},
    {"id": "unsafe-deserialization", "title": "Unsafe pickle (no safe template -> must fail closed)", "cwe": "CWE-502",
     "file": "app/session.py", "tests": [_T, "tests/test_sec_deser.py"], "expected_status": "FAILED_CLOSED", "expected_attempts": 1},
]


def get(sample_id):
    return next((s for s in SAMPLES if s["id"] == sample_id), None)


def listing():
    out = []
    for s in SAMPLES:
        code = (config.SAMPLE_REPO / s["file"]).read_text()
        out.append({**s, "code": code})
    return out
