"""Built-in deterministic rule engine (pure `ast`, never executes target code)."""
import ast
import re
from dataclasses import dataclass, asdict

RULES = {
    "PF-SQLI": ("SQL injection via dynamic query string", "CWE-89", "A03:2021-Injection", "HIGH"),
    "PF-CMDI": ("OS command injection (shell=True / os.system)", "CWE-78", "A03:2021-Injection", "HIGH"),
    "PF-HASH": ("Weak password hash (MD5/SHA-1)", "CWE-327", "A02:2021-Cryptographic Failures", "MEDIUM"),
    "PF-SECRET": ("Hardcoded secret / credential", "CWE-798", "A07:2021-Identification and Authentication Failures", "HIGH"),
    "PF-PATH": ("Path traversal: user input reaches open() unchecked", "CWE-22", "A01:2021-Broken Access Control", "HIGH"),
    "PF-DESER": ("Unsafe deserialization", "CWE-502", "A08:2021-Software and Data Integrity Failures", "HIGH"),
}
SECRET_NAME = re.compile(r"(secret|passw(or)?d|passwd|token|api_?key|private_?key)", re.I)
PATH_GUARD = re.compile(r"realpath|commonpath|is_relative_to|\.resolve\(")
SUBPROC = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call"}


@dataclass
class Finding:
    rule_id: str
    title: str
    cwe: str
    owasp: str
    severity: str
    file: str
    line: int
    end_line: int
    message: str
    snippet: str
    engine: str = "patchshield-rules"
    corroborated_by: list = None
    slice_id: str = ""

    def to_dict(self):
        d = asdict(self)
        d["corroborated_by"] = d["corroborated_by"] or []
        return d


def _dotted(n):
    parts = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr)
        n = n.value
    if isinstance(n, ast.Name):
        parts.append(n.id)
        return ".".join(reversed(parts))
    return ""


def _is_dynamic(node, dyn):
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return isinstance(node, ast.Name) and node.id in dyn


def _names(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _mk(rule, file, node, src_lines, msg):
    title, cwe, owasp, sev = RULES[rule]
    line = getattr(node, "lineno", 1)
    end = getattr(node, "end_lineno", line) or line
    return Finding(rule, title, cwe, owasp, sev, file, line, end, msg, src_lines[line - 1].strip())


def scan_source(source: str, relpath: str):
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    lines = source.splitlines()
    out, seen = [], set()

    def add(rule, node, msg):
        key = (rule, getattr(node, "lineno", 0))
        if key not in seen:
            seen.add(key)
            out.append(_mk(rule, relpath, node, lines, msg))

    scopes = [tree] + [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for scope in scopes:
        nodes = sorted((n for n in ast.walk(scope) if hasattr(n, "lineno")), key=lambda n: (n.lineno, n.col_offset))
        dyn = set()
        tainted = set()
        guarded = False
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            tainted = {a.arg for a in scope.args.args if a.arg not in ("self", "cls")}
            guarded = bool(PATH_GUARD.search(ast.get_source_segment(source, scope) or ""))
        for n in nodes:
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                t = n.targets[0].id
                if _is_dynamic(n.value, dyn):
                    dyn.add(t)
                if tainted & _names(n.value):
                    tainted.add(t)
                if (SECRET_NAME.search(t) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)
                        and len(n.value.value) >= 6 and scope is tree):
                    add("PF-SECRET", n, f"Secret-like constant '{t}' is hardcoded in source")
            if not isinstance(n, ast.Call):
                continue
            name = _dotted(n.func)
            attr = n.func.attr if isinstance(n.func, ast.Attribute) else ""
            if attr in ("execute", "executemany", "executescript") and n.args and _is_dynamic(n.args[0], dyn):
                add("PF-SQLI", n, "Query string built from dynamic data and passed to execute()")
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in n.keywords)
            if (name in SUBPROC and shell) or name in ("os.system", "os.popen"):
                add("PF-CMDI", n, "Command executed through a shell")
            if name in ("hashlib.md5", "hashlib.sha1"):
                add("PF-HASH", n, f"{name.split('.')[1].upper()} is not suitable for password hashing")
            if name in ("pickle.loads", "pickle.load", "marshal.loads", "cPickle.loads"):
                add("PF-DESER", n, f"{name}() on untrusted data allows arbitrary code execution")
            is_sink = (isinstance(n.func, ast.Name) and n.func.id == "open") or attr in ("read_text", "read_bytes")
            if is_sink and not guarded and n.args and tainted & _names(n.args[0]):
                add("PF-PATH", n, "Caller-controlled path reaches open() without containment check")
    return sorted(out, key=lambda f: f.line)
