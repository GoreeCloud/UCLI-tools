"""Recover an earlier controlled body as a new revision, never rewind metadata."""
import datetime as dt
import json
from . import formats, history, metadata
from .formats import DocumentError
from .metadata_edit import controlled, PROFILE, TIME_ROW, decode_document, encode_document
from .workspace import digest


def restore(workspace, path, expected, snapshot_revision, apply=False, expected_plan=None):
    if apply != (expected_plan is not None):
        raise DocumentError("apply requires the reviewed plan digest; preview takes no plan digest")
    if not workspace.history_enabled:
        raise DocumentError("controlled restoration requires explicitly enabled private history")
    with workspace.lock(True), workspace.parent(path) as (fd, name, ext):
        if ext != ".md":
            raise DocumentError("controlled restoration supports Markdown only")
        raw = workspace.raw(fd, name)
        if digest(raw) != expected:
            raise DocumentError("revision conflict; read the current document")
        now = dt.datetime.now(dt.timezone.utc)
        text, style = decode_document(raw)
        current, rev, _, prior_time = controlled(text, now)
        recovered = history.load(workspace, path, snapshot_revision)
        historical_text, historical_style = decode_document(recovered)
        if historical_style != style:
            raise DocumentError("snapshot line endings differ; manual reconciliation required")
        old, old_rev, _, old_time = controlled(historical_text, now)
        number = int(rev[1].removeprefix("rev."))
        old_number = int(old_rev[1].removeprefix("rev."))
        if recovered != raw and (old_number >= number or old_time >= prior_time):
            raise DocumentError("snapshot is not an earlier controlled revision")
        body = old["body"]
        changed = body != current["body"]
        next_revision = rev[1]
        planned = text
        if changed:
            if number >= 999999999:
                raise DocumentError("internal revision exhausted")
            next_revision = f"rev.{number + 1}"
            start = current.start("rows") + rev.start(1)
            end = current.start("rows") + rev.end(1)
            planned = formats.validate_plain(text[:start] + next_revision + text[end:current.start("body")] + body)
            controlled(planned, now)
        payload = json.dumps(["metadata-restore-v1", path, expected, snapshot_revision, digest(encode_document(planned, style))],
                             ensure_ascii=True, separators=(",", ":")).encode()
        plan_sha = digest(payload)
        result = {"schema_version": 1, "plan_sha256": plan_sha, "previous_revision": expected,
                  "restored_from_revision": snapshot_revision, "internal_revision": next_revision,
                  "changed": changed, "applied": False, "timestamp_policy": "assigned at controlled save",
                  "line_endings": "CRLF" if style == "\r\n" else "LF"}
        if not apply:
            return result
        if expected_plan != plan_sha:
            raise DocumentError("reviewed restoration plan mismatch; no write applied")
        if not changed:
            result.update(revision=expected, readback_verified=True)
            return result
        if now.replace(microsecond=0) <= prior_time:
            raise DocumentError("save clock has not advanced beyond prior timestamp")
        if digest(workspace.raw(fd, name)) != expected:
            raise DocumentError("revision conflict before snapshot")
        saved = history.save(workspace, path, raw)
        if digest(workspace.raw(fd, name)) != expected:
            raise DocumentError("revision conflict before write")
        stamp = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        if stamp <= prior_time:
            raise DocumentError("save clock has not advanced beyond prior timestamp")
        match = PROFILE.fullmatch(planned)
        if not match:
            raise DocumentError("planned restoration profile invalid")
        stamp_row = TIME_ROW.search(match["rows"])
        start = match.start("rows") + stamp_row.start(1)
        end = match.start("rows") + stamp_row.end(1)
        timestamp = stamp.isoformat(timespec="seconds").replace("+00:00", "Z")
        final = encode_document(planned[:start] + timestamp + planned[end:], style)
        if not metadata.evaluate(final, raw, stamp)["ok"]:
            raise DocumentError("controlled restoration transition failed")
        if digest(workspace.raw(fd, name)) != expected:
            raise DocumentError("revision conflict before write")
        workspace.write(fd, name, final, replace=True)
        if workspace.raw(fd, name) != final:
            raise DocumentError("restoration readback failed; inspect state before retry")
        result.update(applied=True, revision=digest(final), snapshot_revision=saved,
                      last_edited=timestamp, readback_verified=True)
        return result
