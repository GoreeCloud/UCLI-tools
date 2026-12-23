"""Find broken relative links in a local Markdown folder. No network access."""
import os
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .files import walk
from .text import read

SHOWN = 200
MAX_LINKS = 100000
INLINE = re.compile(r"\]\([ \t]{0,20}(<[^<>\r\n]{1,1024}>|[^\s()<>]{1,1024}(?:\([^\s()<>]{0,200}\)[^\s()<>]{0,200}){0,3})"
                    r"(?:[ \t]{1,20}(?:\"[^\"\r\n]{0,500}\"|'[^'\r\n]{0,500}'))?[ \t]{0,20}\)")
DEFINITION = re.compile(r"(?m)^ {0,3}\[[^\]\r\n]{1,200}\]:[ \t]{1,20}(<[^<>\r\n]{1,1024}>|[^\s<>]{1,1024})")
FENCE = re.compile(r" {0,3}(`{3,}|~{3,})")
CODE = re.compile(r"(`{1,8})(?!`)[^\r\n]{1,2000}?(?<!`)\1(?!`)")


def _without_code(content):
    """Blank fenced and inline code, keeping every line in place."""
    lines, fence = [], None
    for line in content.split("\n"):
        mark = FENCE.match(line)
        if fence:
            if mark and mark[1][0] == fence[0] and len(mark[1]) >= len(fence) and not line[mark.end():].strip():
                fence = None
            lines.append("")
        elif mark:
            fence = mark[1]
            lines.append("")
        else:
            lines.append(CODE.sub("", line))
    return "\n".join(lines)


def links(root):
    """Check that relative link targets exist inside the chosen folder."""
    base = Path(root)
    counts = dict(files=0, links_checked=0, external_skipped=0, headings_skipped=0, absolute_skipped=0,
                  outside_skipped=0)
    known, findings, total = {}, [], 0
    for path, _ in walk(base, skip=(".git",)):
        if path.suffix.lower() not in (".md", ".markdown"):
            continue
        name = path.relative_to(base).as_posix()
        try:
            content = _without_code(read(path))
        except ValueError:
            raise ValueError("not readable UTF-8 text within 4 MiB: " + name) from None
        counts["files"] += 1
        for match in sorted((*INLINE.finditer(content), *DEFINITION.finditer(content)), key=lambda m: m.start()):
            if sum(counts.values()) - counts["files"] >= MAX_LINKS:
                raise ValueError("folder exceeds 100000 links")
            target = match[1].strip("<>")
            if target.startswith("#"):
                counts["headings_skipped"] += 1
                continue
            try:
                url = urlsplit(target)
                local = unquote(url.path, errors="strict")
            except ValueError:
                url, local = None, "\0"
            if url is not None and (url.scheme or url.netloc):
                counts["external_skipped"] += 1
                continue
            if local.startswith(("/", "\\")):
                counts["absolute_skipped"] += 1
                continue
            if any(ord(char) < 32 for char in local):
                problem = "invalid"
            else:
                place = os.path.normpath(os.path.join(os.path.dirname(name), local))
                if place == ".." or place.startswith(".." + os.sep):
                    counts["outside_skipped"] += 1
                    continue
                if place not in known:
                    known[place] = os.path.lexists(base / place)
                problem = None if known[place] else "missing"
            counts["links_checked"] += 1
            if problem:
                total += 1
                if len(findings) < SHOWN:
                    findings.append({"file": name, "line": content.count("\n", 0, match.start()) + 1,
                                     "target": target, "problem": problem})
    if not counts["files"]:
        raise ValueError("no Markdown files found")
    return {"ok": not total, "findings_total": total, "findings": findings, **counts}
