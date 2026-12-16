"""Deterministic rule-guided fix templates (used when no LLM key is configured, or the LLM call fails).

Each template takes the enclosing code slice and returns (new_code, needed_imports) or None when the code
shape is not recognised -> the job then fails closed instead of guessing.
"""
import json
import re
import shlex


def _sqli(code, f, attempt, fb):
    var = None
    m = re.search(r'"(?P<pre>[^"]*)\'"\s*\+\s*(?P<var>\w+)\s*\+\s*"\'"', code)
    if m:
        var = m.group("var")
        code = code[:m.start()] + f'"{m.group("pre")}?"' + code[m.end():]
    else:
        m = re.search(r'f"(?P<pre>[^"{]*?)\'?\{(?P<var>\w+)\}\'?(?P<post>[^"{]*)"', code)
        if m:
            var = m.group("var")
            code = code[:m.start()] + f'"{m.group("pre")}?{m.group("post")}"' + code[m.end():]
        else:
            m = re.search(r'"(?P<pre>[^"]*)"\s*\+\s*(?P<var>\w+)\s*$', code, re.M)
            if m:
                var = m.group("var")
                code = code[:m.start()] + f'"{m.group("pre")}?"' + code[m.end():]
    if not var:
        return None
    new, n = re.subn(r"\.execute\((\w+)\)", rf".execute(\1, ({var},))", code, count=1)
    return (new, []) if n else None


def _cmdi(code, f, attempt, fb):
    m = re.search(
        r'(subprocess\.\w+)\(\s*(?:(?P<q>["\'])(?P<lit>(?:(?!(?P=q)).)*)(?P=q)\s*\+\s*(?P<v>\w+)|f(?P<fq>["\'])(?P<fs>(?:(?!(?P=fq)).)*)(?P=fq))\s*,\s*shell=True\s*,?\s*',
        code,
    )
    if not m:
        return None
    tmpl = f'{m.group("lit")}{{{m.group("v")}}}' if m.group("lit") is not None else m.group("fs")
    toks = shlex.split(tmpl)
    items = [f'f{json.dumps(t)}' if re.search(r"\{[A-Za-z_]\w*\}", t) else json.dumps(t) for t in toks]
    rest = code[m.end():]
    sep = "" if rest.lstrip().startswith(")") else ", "
    return code[:m.start()] + f'{m.group(1)}([{", ".join(items)}]{sep}' + rest, []


def _hash(code, f, attempt, fb):
    new, n = re.subn(r"hashlib\.(?:md5|sha1)\((.+?)\)\.hexdigest\(\)",
                     r'hashlib.pbkdf2_hmac("sha256", \1, os.environ.get("APP_PASSWORD_SALT", "patchshield-demo-salt").encode(), 200_000).hex()',
                     code)
    return (new, ["hashlib", "os"]) if n else None


def _secret(code, f, attempt, fb):
    m = re.match(r'^(\s*)([A-Za-z_]\w*)\s*=\s*(["\'])[^"\']+\3\s*$', code.strip("\n"))
    if not m:
        return None
    return f'{m.group(1)}{m.group(2)} = os.environ.get("{m.group(2)}") or secrets.token_hex(32)\n', ["os", "secrets"]


def _path(code, f, attempt, fb):
    m = re.search(r"^(?P<ind>[ \t]*)(?P<var>\w+)\s*=\s*os\.path\.join\((?P<base>.+?),\s*(?P<arg>\w+)\)\s*$", code, re.M)
    if not m:
        return None
    ind, var, base, arg = m.group("ind", "var", "base", "arg")
    if attempt == 1:
        # First-pass heuristic: strip "../" from the input (a classic, bypassable sanitiser).
        block = f'{ind}{arg} = {arg}.replace("../", "")\n'
        return code[:m.start()] + block + code[m.start():], []
    block = (f'{ind}{var} = os.path.realpath({var})\n'
             f'{ind}if os.path.commonpath([os.path.realpath({base}), {var}]) != os.path.realpath({base}):\n'
             f'{ind}    raise ValueError("path escapes base directory")\n')
    return code[:m.end()] + "\n" + block.rstrip("\n") + code[m.end():], ["os"]


TEMPLATES = {"PF-SQLI": _sqli, "PF-CMDI": _cmdi, "PF-HASH": _hash, "PF-SECRET": _secret, "PF-PATH": _path}
EXPLAIN = {
    "PF-SQLI": "Replaced string-built SQL with a parameterised query (placeholder + bound parameter).",
    "PF-CMDI": "Removed shell=True and passed an argument vector so user input is never parsed by a shell.",
    "PF-HASH": "Replaced MD5/SHA-1 with PBKDF2-HMAC-SHA256 (200k iterations).",
    "PF-SECRET": "Moved the hardcoded secret to an environment variable with a random per-process fallback.",
    "PF-PATH": {1: "Stripped '../' sequences from the user-supplied name.",
                2: "Resolved the real path and enforced containment inside the base directory."},
}


def explain(rule, attempt):
    e = EXPLAIN.get(rule, "")
    return e.get(attempt, e.get(2, "")) if isinstance(e, dict) else e
