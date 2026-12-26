"""Local text comparison and hidden-character inspection."""
import difflib
import unicodedata

from .text import read

MAX_LINES = 5000
SHOWN = 200
SHOWN_DIFF = 2000
DIRECTION = {0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}


def diff(left, right):
    """Return a bounded unified diff of two text files."""
    a, b = read(left), read(right)
    x, y = a.splitlines(), b.splitlines()
    if max(len(x), len(y)) > MAX_LINES:
        raise ValueError("text exceeds 5000 lines")
    rows = list(difflib.unified_diff(x, y, "left", "right", lineterm=""))
    body = rows[2:]
    return {"identical": a == b, "only_line_endings_differ": a != b and x == y,
            "added": sum(row.startswith("+") for row in body), "removed": sum(row.startswith("-") for row in body),
            "truncated": len(rows) > SHOWN_DIFF, "diff": rows[:SHOWN_DIFF]}


def hidden_check(path):
    """Report invisible, direction-changing and control characters."""
    findings, total = [], 0
    line, start = 1, 0
    content = read(path)
    for index, char in enumerate(content):
        if char == "\n":
            line, start = line + 1, index + 1
            continue
        category = unicodedata.category(char)
        if category not in ("Cc", "Cf") or char == "\t" or (char == "\ufeff" and index == 0):
            continue
        if char == "\r" and content[index + 1:index + 2] == "\n":
            continue
        total += 1
        if len(findings) < SHOWN:
            findings.append({"line": line, "column": index - start + 1, "code": f"U+{ord(char):04X}",
                             "name": unicodedata.name(char, "control character"),
                             "kind": "text-direction" if ord(char) in DIRECTION else
                                     "control" if category == "Cc" else "invisible"})
    return {"ok": not total, "findings_total": total, "findings": findings}
