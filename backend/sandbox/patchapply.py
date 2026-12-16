"""Strict unified-diff applier (context must match exactly, otherwise the patch is rejected)."""
import re
from pathlib import Path

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class PatchError(Exception):
    pass


def parse(diff: str):
    files, cur = [], None
    for line in diff.splitlines():
        if line.startswith("--- "):
            cur = {"path": None, "hunks": []}
            files.append(cur)
            cur["old"] = line[4:].strip()
        elif line.startswith("+++ ") and cur is not None:
            p = line[4:].strip()
            cur["path"] = p[2:] if p.startswith("b/") else p
        elif line.startswith("@@") and cur is not None:
            m = HUNK.match(line)
            if not m:
                raise PatchError(f"bad hunk header: {line}")
            cur["hunks"].append({"start": int(m.group(1)), "lines": []})
        elif cur and cur["hunks"] and line[:1] in (" ", "+", "-"):
            cur["hunks"][-1]["lines"].append(line)
        elif cur and cur["hunks"] and line == "":
            cur["hunks"][-1]["lines"].append(" ")
    return files


def apply_diff(root: Path, diff: str):
    root = Path(root).resolve()
    touched = []
    for fd in parse(diff):
        rel = fd["path"]
        target = (root / rel).resolve()
        if root not in target.parents:
            raise PatchError(f"patch path escapes workspace: {rel}")
        src = target.read_text(encoding="utf-8").split("\n")
        if src and src[-1] == "":
            src.pop()
        out, pos = [], 0
        for h in fd["hunks"]:
            start = h["start"] - 1
            out.extend(src[pos:start])
            pos = start
            for ln in h["lines"]:
                tag, text = ln[0], ln[1:]
                if tag in (" ", "-"):
                    if pos >= len(src) or src[pos] != text:
                        raise PatchError(f"context mismatch in {rel} at line {pos + 1}")
                    pos += 1
                    if tag == " ":
                        out.append(text)
                else:
                    out.append(text)
        out.extend(src[pos:])
        target.write_text("\n".join(out) + "\n", encoding="utf-8")
        touched.append(rel)
    if not touched:
        raise PatchError("diff contains no file changes")
    return touched
