"""Patch synthesis: LLM (if configured) -> template fallback. Produces a unified diff; never touches the source repo."""
from dataclasses import dataclass, field
from pathlib import Path

from . import llm, templates
from .diffing import ensure_imports, make_diff


@dataclass
class PatchResult:
    ok: bool
    diff: str = ""
    files_after: dict = field(default_factory=dict)
    explanation: list = field(default_factory=list)
    regression_assertions: list = field(default_factory=list)
    mode: str = "fallback-template"   # "llm:<provider>" | "fallback-template"
    notes: list = field(default_factory=list)
    error: str = ""


def synthesize(root: Path, findings: list, slices: dict, attempt: int, feedback: str = "") -> PatchResult:
    root = Path(root)
    patchable = [f for f in findings if f["slice_id"] in slices]
    if not patchable:
        return PatchResult(False, error="no patchable findings (only engine-level findings without a code slice)")
    prov = llm.provider()
    res = PatchResult(True, mode=f"llm:{prov}" if prov else "fallback-template")
    before = {}
    by_file = {}
    for sid in {f["slice_id"] for f in patchable}:
        by_file.setdefault(slices[sid]["file"], []).append(sid)
    after = {}
    need_imports = {}
    for rel, sids in by_file.items():
        src = (root / rel).read_text(encoding="utf-8")
        before[rel] = src
        lines = src.splitlines()
        for sid in sorted(sids, key=lambda s: slices[s]["start"], reverse=True):
            sl = slices[sid]
            fs = [f for f in patchable if f["slice_id"] == sid]
            new_code, imps, used_llm = None, [], False
            if prov:
                try:
                    p = llm.synthesize(sl["code"], fs, sl["imports"], feedback or None)
                    new_code, imps, used_llm = p.patched_code.rstrip("\n") + "\n", p.imports, True
                    res.explanation.append(p.explanation)
                    if p.regression_assertion:
                        res.regression_assertions.append(p.regression_assertion)
                except Exception as e:  # network / schema errors -> deterministic fallback, flagged in the response
                    res.mode = "fallback-template"
                    res.notes.append(f"LLM call failed ({type(e).__name__}: {str(e)[:120]}); used template fallback")
            if not used_llm:
                code = sl["code"]
                for f in fs:
                    tpl = templates.TEMPLATES.get(f["rule_id"])
                    out = tpl(code, f, attempt, feedback) if tpl else None
                    if out is None:
                        res.ok = False
                        res.error = (f"No safe fix template for {f['rule_id']} in {sid}"
                                     if tpl is None else f"Template for {f['rule_id']} did not match the code shape in {sid}")
                        return res
                    code, i = out
                    imps += i
                    res.explanation.append(f"[{f['rule_id']}] {templates.explain(f['rule_id'], attempt)}")
                new_code = code
            lines[sl["start"] - 1:sl["end"]] = new_code.rstrip("\n").split("\n")
            need_imports.setdefault(rel, []).extend(imps)
        after[rel] = "\n".join(lines) + "\n"
    try:
        for rel, names in need_imports.items():
            after[rel] = ensure_imports(after[rel], names)
        compile(after[rel], rel, "exec") if after else None
    except SyntaxError as e:
        res.ok, res.error = False, f"Patched code does not parse: {e}"
        return res
    res.files_after = after
    res.diff = make_diff(before, after)
    if not res.diff:
        res.ok, res.error = False, "Patch produced no change"
    return res
