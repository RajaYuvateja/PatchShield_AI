"""AST context slicing: enclosing function/statement + imports (tree-sitter, with ast/line-window fallbacks)."""
import ast

try:
    import tree_sitter_python as _tsp
    from tree_sitter import Language, Parser
    _PARSER = Parser(Language(_tsp.language()))
except Exception:  # pragma: no cover
    _PARSER = None


def engine_name():
    return "tree-sitter" if _PARSER else "ast-fallback"


def _ts_slice(source, line):
    lines = source.splitlines()
    if not (1 <= line <= len(lines)):
        return None
    tree = _PARSER.parse(source.encode())
    root = tree.root_node
    row = line - 1
    line_text = lines[row]
    col = len(line_text) - len(line_text.lstrip())
    node = root.named_descendant_for_point_range((row, col), (row, col))
    fn = stmt = None
    while node is not None and node.type != "module":
        if node.type == "function_definition" and fn is None:
            fn = node
        if node.parent is not None and node.parent.type == "module":
            stmt = node
        node = node.parent
    pick = fn or stmt
    if pick is None:
        return None
    if pick.parent is not None and pick.parent.type == "decorated_definition":
        pick = pick.parent
    imports = [c.text.decode() for c in root.children if c.type in ("import_statement", "import_from_statement")]
    end_row = pick.end_point[0] if pick.end_point[1] == 0 and pick.end_point[0] > pick.start_point[0] else pick.end_point[0] + 1
    return pick.start_point[0] + 1, end_row, ("function" if fn else "statement"), imports


def _ast_slice(source, line):
    tree = ast.parse(source)
    best = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= n.end_lineno:
            if best is None or n.lineno >= best.lineno:
                best = n
    imports = [ast.get_source_segment(source, n) for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    if best:
        start = min([best.lineno] + [d.lineno for d in best.decorator_list])
        return start, best.end_lineno, "function", imports
    for n in tree.body:
        if n.lineno <= line <= n.end_lineno:
            return n.lineno, n.end_lineno, "statement", imports
    return None


def slice_context(source: str, line: int):
    """Return dict(start, end, kind, imports, code, engine) for the code enclosing `line`."""
    lines = source.splitlines()
    res, eng = None, None
    for eng_name, fn in (("tree-sitter", _ts_slice if _PARSER else None), ("ast-fallback", _ast_slice)):
        if fn is None:
            continue
        try:
            res = fn(source, line)
            eng = eng_name
            if res:
                break
        except Exception:
            res = None
    if not res:
        start, end = max(1, line - 10), min(len(lines), line + 10)
        res, eng = (start, end, "line-window", []), "line-window"
    start, end, kind, imports = res
    return {"start": start, "end": end, "kind": kind, "imports": imports, "engine": eng,
            "code": "\n".join(lines[start - 1:end]) + "\n"}
