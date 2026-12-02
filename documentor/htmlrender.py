"""Small, safe Markdown subset for offline HTML exports.

No raw HTML, active links, remote images, scripts, or external assets.
Unrecognized Markdown remains literal. This is not a CommonMark parser.
"""
import re
from html import escape

INLINE = re.compile(r"`([^`\n]+)`|\*\*([^*\n]+)\*\*|\*([^*\n]+)\*")
HEAD = re.compile(r"(#{1,6}) (.*)")
BULLET = re.compile(r"[-+*] (.*)")
ORDERED = re.compile(r"([0-9]{1,9})\. (.*)")
FENCE = re.compile(r"```[A-Za-z0-9_-]{0,32}\s*")
SEPARATOR = re.compile(r":?-{3,}:?")
STYLE = """body{font-family:system-ui,sans-serif;max-width:48rem;margin:3rem auto;padding:0 1rem;line-height:1.6;color:#202124;background:#fff;overflow-wrap:anywhere}
h1,h2,h3,h4,h5,h6{line-height:1.25;margin:1.3em 0 .55em}p,li,td,th{white-space:pre-wrap}pre{white-space:pre-wrap;background:#f2f3f5;padding:1rem;border-radius:.4rem}code{font-family:monospace}blockquote{border-left:.25rem solid #74777c;margin:1em 0;padding:0 1rem}table{border-collapse:collapse;width:100%;margin:1em 0}td,th{border:1px solid #92969a;text-align:left;padding:.5em;vertical-align:top}th{background:#f2f3f5}@media print{body{margin:0;max-width:none}tr{break-inside:avoid}h1,h2,h3{break-after:avoid}}"""


def inline(text):
    out = []
    last = 0
    for m in INLINE.finditer(text):
        out.append(escape(text[last:m.start()]))
        index = next(i for i in (1, 2, 3) if m.group(i) is not None)
        tag = {1:"code", 2:"strong", 3:"em"}[index]
        out.append(f"<{tag}>{escape(m.group(index))}</{tag}>")
        last = m.end()
    out.append(escape(text[last:]))
    return "".join(out)


def cells(line):
    stripped = line.strip()
    if "|" not in stripped or "\\|" in stripped:
        return []
    parts = stripped.removeprefix("|").removesuffix("|").split("|")
    return [x.strip() for x in parts] if 2 <= len(parts) <= 32 else []


def table_header(lines, i):
    if i + 1 >= len(lines):
        return []
    header, separator = cells(lines[i]), cells(lines[i+1])
    if header and len(header) == len(separator) and all(SEPARATOR.fullmatch(x) for x in separator):
        return header
    return []


def render(text):
    lines = text.split("\n")
    i = 0
    result = []
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if FENCE.fullmatch(line):
            start = i
            i += 1
            while i < len(lines) and lines[i].strip() != "```":
                i += 1
            if i < len(lines):
                result.append("<pre><code>" + escape("\n".join(lines[start+1:i])) + "</code></pre>")
                i += 1
            else:
                # Unterminated fence is literal; do not discard text.
                result.append("<pre>" + escape("\n".join(lines[start:])) + "</pre>")
            continue
        h = HEAD.fullmatch(line)
        if h:
            level = len(h[1])
            result.append(f"<h{level}>{inline(h[2])}</h{level}>")
            i += 1
            continue
        header = table_header(lines, i)
        if header:
            result.append("<table><thead><tr>" + "".join(f'<th scope="col">{inline(x)}</th>' for x in header) + "</tr></thead><tbody>")
            i += 2
            while i < len(lines):
                row = cells(lines[i])
                if len(row) != len(header):
                    break
                result.append("<tr>" + "".join(f"<td>{inline(x)}</td>" for x in row) + "</tr>")
                i += 1
            result.append("</tbody></table>")
            continue
        bullet, ordered = BULLET.fullmatch(line), ORDERED.fullmatch(line)
        if bullet or ordered:
            pattern, tag = (BULLET, "ul") if bullet else (ORDERED, "ol")
            result.append("<ul>" if bullet else f'<ol start="{int(ordered[1])}">')
            while i < len(lines) and (m := pattern.fullmatch(lines[i])):
                result.append(f"<li>{inline(m[1] if bullet else m[2])}</li>")
                i += 1
            result.append(f"</{tag}>")
            continue
        if line.startswith("> "):
            result.append("<blockquote>")
            while i < len(lines) and lines[i].startswith("> "):
                result.append(f"<p>{inline(lines[i][2:])}</p>")
                i += 1
            result.append("</blockquote>")
            continue
        result.append(f"<p>{inline(line)}</p>")
        i += 1
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<title>Document</title><style>' + STYLE + '</style></head><body><main>'
            + "".join(result) + "</main></body></html>").encode("utf-8")
