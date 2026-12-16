import ast
import difflib


def make_diff(files_before: dict, files_after: dict) -> str:
    chunks = []
    for rel in sorted(files_after):
        a, b = files_before[rel], files_after[rel]
        if a == b:
            continue
        chunks.extend(difflib.unified_diff(a.splitlines(keepends=True), b.splitlines(keepends=True),
                                           fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3))
    return "".join(chunks)


def ensure_imports(source: str, names):
    """Insert `import X` after the last top-level import (or module docstring) for each missing X."""
    tree = ast.parse(source)
    have = {a.name for n in tree.body if isinstance(n, ast.Import) for a in n.names}
    missing = [n for n in dict.fromkeys(names) if n and n not in have]
    if not missing:
        return source
    lines = source.splitlines()
    imps = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    if imps:
        at = imps[-1].end_lineno
    elif tree.body and isinstance(tree.body[0], ast.Expr) and isinstance(getattr(tree.body[0], "value", None), ast.Constant):
        at = tree.body[0].end_lineno
    else:
        at = 0
    new = [f"import {m}" for m in missing]
    if at and not imps:
        new = [""] + new
    lines[at:at] = new
    return "\n".join(lines) + "\n"
