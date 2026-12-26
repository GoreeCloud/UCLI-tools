"""Bounded, read-only Markdown document-control checks; no document content output."""
import datetime as dt
import re
from .formats import DocumentError, MAX_PLAIN
from .workspace import digest

REV = re.compile(r"(rev\.)?([1-9][0-9]{0,8})(?:\.[0-9]{1,9}){0,5}(?: \([^()\r\n]{1,160}\))?", re.ASCII)
SEQ = re.compile(r"(rev\.)?([1-9][0-9]{0,8})(?: \([^()\r\n]{1,160}\))?", re.ASCII)
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2})", re.ASCII)
ROW = re.compile(r"^ {0,3}\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*$")
SEP = re.compile(r":?-{3,}:?")
FENCE = re.compile(r"^ {0,3}([~\x60]{3,})(.*)$")
KEYS = {
    "internal document revision": "revision", "internal revision": "revision",
    "internal version": "revision", "internal version number": "revision",
    "last edited": "timestamp", "last-edited": "timestamp",
}
HEADERS = {"document control", "document metadata", "field", "metadata"}


def fields(text):
    """Recognize only explicit two-column control tables before the body."""
    found = {"revision": [], "timestamp": []}
    tables = []
    active = None
    comment = False
    header = None
    in_table = False
    fence = None
    for line in text.splitlines():
        if not fence and (comment or "<!--" in line):
            # Treat comment-containing lines as inert, not document metadata.
            tail = line if comment else line.split("<!--", 1)[1]
            comment = "-->" not in tail
            header, in_table, active = None, False, None
            continue
        m = FENCE.match(line)
        if fence:
            if m and set(m[1]) == {fence[0]} and len(m[1]) >= fence[1] and not m[2].strip():
                fence = None
            continue
        if m and len(set(m[1])) == 1:
            fence = (m[1][0], len(m[1]))
            header, in_table, active = None, False, None
            continue
        if re.match(r"^ {0,3}#{2,6}(?:\s|$)", line):
            break
        m = ROW.match(line)
        if not m:
            header, in_table, active = None, False, None
            continue
        key, value = (part.strip().strip("*").strip() for part in m.groups())
        key = key.casefold()
        if in_table:
            if key in KEYS:
                active[KEYS[key]].append(value)
        elif header and SEP.fullmatch(key) and SEP.fullmatch(value):
            in_table = True
            active = {"revision": [], "timestamp": []}
            tables.append(active)
        else:
            header = key in HEADERS and value.casefold() in {"value", "details", "description"}
    candidates = [table for table in tables if any(table.values())]
    if len(candidates) > 1:
        # Do not combine unrelated metadata tables into a synthetic pass.
        return {"revision": [], "timestamp": []}, True
    if candidates:
        found = candidates[0]
    return found, False


def assess(raw, now):
    if len(raw) > MAX_PLAIN:
        raise DocumentError("metadata input exceeds text limit")
    text = raw.decode("utf-8")
    if "\x00" in text or "\r" in text.replace("\r\n", ""):
        raise DocumentError("unsupported Markdown text")
    values, ambiguous = fields(text)
    if ambiguous:
        return {"revision": "ambiguous_tables", "timestamp": "ambiguous_tables"}, {}
    statuses = {}
    parsed = {}
    for key, entries in values.items():
        if len(entries) != 1:
            statuses[key] = "missing_or_unsupported" if not entries else "duplicate"
            continue
        value = entries[0]
        if key == "revision":
            statuses[key] = "valid" if REV.fullmatch(value) else "invalid"
            parsed[key] = value
        else:
            try:
                match = TIME.fullmatch(value)
                if not match:
                    raise ValueError
                offset = match[1]
                if offset != "Z" and (int(offset[4:]) >= 60 or int(offset[1:3]) * 60 + int(offset[4:]) > 840 or offset == "-00:00"):
                    raise ValueError
                stamp = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
                statuses[key] = "future" if stamp > now else "valid"
                parsed[key] = stamp
            except ValueError:
                statuses[key] = "invalid"
    return statuses, parsed


def evaluate(current, previous=None, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    status, values = assess(current, now)
    result = {"schema_version": 1, "fields": status, "ok": all(v == "valid" for v in status.values()),
              "scope": "structural control-table validation; not proof of historical edit time"}
    if previous is None:
        return result
    prior_status, prior_values = assess(previous, now)
    result["previous_fields"] = prior_status
    if not result["ok"] or any(v != "valid" for v in prior_status.values()):
        transition = "unverified_metadata"
    elif previous == current:
        transition = "unchanged"
    else:
        before, after = (SEQ.fullmatch(v["revision"]) for v in (prior_values, values))
        if not before or not after or before[1] != after[1]:
            transition = "unsupported_numbering_scheme"
        elif int(after[2]) != int(before[2]) + 1:
            transition = "revision_not_incremented"
        elif values["timestamp"] <= prior_values["timestamp"]:
            transition = "timestamp_not_advanced"
        else:
            transition = "advanced"
    result["transition"] = transition
    result["ok"] = transition in {"unchanged", "advanced"}
    return result


def check(workspace, path, expected, previous=None, previous_expected=None):
    if (previous is None) != (previous_expected is None) or previous == path:
        raise DocumentError("previous snapshot requires a distinct path and expected digest")
    def snapshot(p, revision):
        with workspace.parent(p) as (fd, name, ext):
            if ext != ".md":
                raise DocumentError("metadata checks support Markdown only")
            data = workspace.raw(fd, name)
            if digest(data) != revision:
                raise DocumentError("metadata snapshot revision conflict")
            return data
    with workspace.lock():
        current = snapshot(path, expected)
        prior = snapshot(previous, previous_expected) if previous is not None else None
        return evaluate(current, prior)
