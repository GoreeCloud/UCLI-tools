"""Opt-in, revision-controlled Markdown editing for a strict local profile."""
import datetime as dt
import json
import re
from . import formats, history, metadata
from .formats import DocumentError
from .workspace import digest

PROFILE = re.compile(r"\A# [^\n]+\n\n\| (?:Document control|Field) \| Value \|\n\| --- \| --- \|\n(?P<rows>(?:\| [^\n|]+ \| [^\n|]+ \|\n)+)\n(?P<body>\S[\s\S]*)\Z")
REV_ROW = re.compile(r"(?m)^\| Internal document revision \| (rev\.[1-9][0-9]{0,8}) \|$")
TIME_ROW = re.compile(r"(?m)^\| Last edited \| ([^\n|]+) \|$")
EDITION_ROW = re.compile(r"(?m)^\| External document version \| [^\n|]+ \|$")


def decode_document(raw):
    """Accept only uniform LF or CRLF; preserve the original encoding on save."""
    if len(raw) > formats.MAX_PLAIN:
        raise DocumentError("controlled Markdown exceeds text limit")
    text = raw.decode("utf-8")
    style = "\r\n" if "\r\n" in text else "\n"
    logical = text.replace("\r\n", "\n") if style == "\r\n" else text
    if style == "\r\n" and logical.replace("\n", "\r\n") != text:
        raise DocumentError("mixed or lone-CR line endings require manual reconciliation")
    formats.validate_plain(logical)
    return logical, style


def encode_document(text, style):
    """Serialize the validated logical text without silently changing line endings."""
    formats.validate_plain(text)
    raw = text.replace("\n", style).encode("utf-8")
    if len(raw) > formats.MAX_PLAIN:
        raise DocumentError("controlled Markdown exceeds text limit")
    return raw


def controlled(text, now):
    """Require an explicit canonical header; never infer or rewrite legacy fields."""
    formats.validate_plain(text)
    match = PROFILE.fullmatch(text)
    if not match:
        raise DocumentError("unsupported controlled Markdown profile")
    rows = match["rows"]
    revisions = list(REV_ROW.finditer(rows))
    stamps = list(TIME_ROW.finditer(rows))
    if len(revisions) != 1 or len(stamps) != 1 or len(EDITION_ROW.findall(rows)) != 1:
        raise DocumentError("controlled profile requires unique canonical revision, edition and timestamp rows")
    status, values = metadata.assess(text.encode(), now)
    if any(value != "valid" for value in status.values()):
        raise DocumentError("current document metadata requires remediation")
    # Reject ambiguous or noncanonical alternative metadata keys in the control table.
    if values["revision"] != revisions[0][1]:
        raise DocumentError("controlled revision mismatch")
    return match, revisions[0], stamps[0], values["timestamp"]


def plan(text, edits, now):
    match, revision, stamp, previous = controlled(text, now)
    if not isinstance(edits, list) or not 1 <= len(edits) <= 32:
        raise DocumentError("controlled patch requires 1–32 sequential replacements")
    body = match["body"]
    for i, edit in enumerate(edits, 1):
        if (not isinstance(edit, dict) or set(edit) != {"old", "new"}
                or not isinstance(edit["old"], str) or not edit["old"]
                or not isinstance(edit["new"], str)):
            raise DocumentError("each patch edit requires nonempty old and string new")
        old, new = formats.validate_text(edit["old"]), formats.validate_text(edit["new"])
        if body.count(old) != 1:
            raise DocumentError(f"body patch edit {i} must match exactly once")
        body = formats.validate_plain(body.replace(old, new, 1))
    if body == match["body"]:
        return text, revision[1], previous, False
    heading = r"\A## [^\n]+(?:\n|$)"
    if re.match(heading, match["body"]) and not re.match(heading, body):
        raise DocumentError("controlled patch must preserve a body heading")
    number = int(revision[1].removeprefix("rev."))
    if number >= 999999999:
        raise DocumentError("internal revision exhausted")
    next_revision = f"rev.{number + 1}"
    start = match.start("rows") + revision.start(1)
    end = match.start("rows") + revision.end(1)
    # Timestamp remains untouched until an authorized save.
    planned = text[:start] + next_revision + text[end:match.start("body")] + body
    # The planned document must still have one unambiguous control table.
    controlled(planned, now)
    return planned, next_revision, previous, True


def controlled_patch(workspace, path, expected, edits, apply=False, expected_plan=None):
    """Preview content intent; apply only a matching plan with private recovery."""
    if apply != (expected_plan is not None):
        raise DocumentError("apply requires the reviewed plan digest; preview takes no plan digest")
    with workspace.lock(True), workspace.parent(path) as (fd, name, ext):
        if ext != ".md":
            raise DocumentError("controlled patch supports Markdown only")
        raw = workspace.raw(fd, name)
        if digest(raw) != expected:
            raise DocumentError("revision conflict; read the current document and retry")
        text, style = decode_document(raw)
        now = dt.datetime.now(dt.timezone.utc)
        planned, next_revision, previous, changed = plan(text, edits, now)
        # Bind source identity, exact target and planned content; no private text in receipt.
        payload = json.dumps(["metadata-patch-v1", path, expected, digest(encode_document(planned, style))],
                             ensure_ascii=True, separators=(",", ":")).encode()
        plan_sha = digest(payload)
        result = {"schema_version": 1, "plan_sha256": plan_sha, "previous_revision": expected,
                  "internal_revision": next_revision, "changed": changed, "applied": False,
                  "timestamp_policy": "assigned at controlled save",
                  "line_endings": "CRLF" if style == "\r\n" else "LF"}
        if not apply:
            return result
        if expected_plan != plan_sha:
            raise DocumentError("reviewed plan mismatch; no write applied")
        if not changed:
            result.update(revision=expected, readback_verified=True)
            return result
        if not workspace.history_enabled:
            raise DocumentError("controlled patch requires explicitly enabled private recovery history")
        # Reject same-second or reversed-clock edits before saving any history.
        if now.replace(microsecond=0) <= previous:
            raise DocumentError("save clock has not advanced beyond prior timestamp")
        if digest(workspace.raw(fd, name)) != expected:
            raise DocumentError("revision conflict before snapshot")
        snapshot = history.save(workspace, path, raw)
        if digest(workspace.raw(fd, name)) != expected:
            raise DocumentError("revision conflict before write")
        stamp = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        if stamp <= previous:
            raise DocumentError("save clock has not advanced beyond prior timestamp")
        match = PROFILE.fullmatch(planned)
        if not match:
            raise DocumentError("planned controlled profile invalid")
        stamp_row = TIME_ROW.search(match["rows"])
        start = match.start("rows") + stamp_row.start(1)
        end = match.start("rows") + stamp_row.end(1)
        timestamp = stamp.isoformat(timespec="seconds").replace("+00:00", "Z")
        final = encode_document(planned[:start] + timestamp + planned[end:], style)
        if not metadata.evaluate(final, raw, stamp)["ok"]:
            raise DocumentError("controlled transition validation failed")
        if digest(workspace.raw(fd, name)) != expected:
            raise DocumentError("revision conflict before write")
        workspace.write(fd, name, final, replace=True)
        if workspace.raw(fd, name) != final:
            raise DocumentError("controlled save readback failed; inspect state before retry")
        result.update(applied=True, revision=digest(final), snapshot_revision=snapshot,
                      last_edited=timestamp, readback_verified=True)
        return result
