"""Explicit first controlled baseline for narrowly supported local Markdown."""
import datetime as dt
import json
import re
from . import formats, history, metadata
from .formats import DocumentError
from .metadata_edit import controlled
from .workspace import digest

# A deliberately narrow profile: do not try to interpret arbitrary legacy headers.
SOURCE = re.compile(r"\A(?P<title># [^\n]+)\n\n(?P<body>## [^\n]+(?:\n[\s\S]*)?)\Z")
EDITION = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,5}(?:-[A-Za-z0-9][A-Za-z0-9.-]{0,63})?", re.ASCII)
MARKER = re.compile(r"\b(?:document[ -]+control|document[ -]+metadata|internal[ -]+(?:document[ -]+)?(?:revision|version)|external[ -]+(?:document[ -]+)?(?:edition|version)|last[ -]+(?:edited|updated)|revision[ -]+number|version[ -]+number)\b|(?im:^[ \t]*(?:\|[ \t]*)?(?:\*{1,2})?(?:version|revision|edition)(?:\*{1,2})?[ \t]*(?:[:|]))", re.I)


def candidate(text, edition, stamp):
    formats.validate_text(text)
    match = SOURCE.fullmatch(text)
    if not match or MARKER.search(text):
        raise DocumentError("unsupported or previously controlled Markdown; manual reconciliation required")
    if not isinstance(edition, str) or not EDITION.fullmatch(edition):
        raise DocumentError("explicit numeric external edition required")
    return formats.validate_text(
        match["title"] + "\n\n| Document control | Value |\n| --- | --- |\n"
        "| Internal document revision | rev.1 |\n"
        f"| External document version | {edition} |\n"
        f"| Last edited | {stamp} |\n\n" + match["body"]
    )


def initialize(workspace, path, expected, edition, apply=False, expected_plan=None):
    if apply != (expected_plan is not None):
        raise DocumentError("apply requires the reviewed plan digest; preview takes no plan digest")
    with workspace.lock(True), workspace.parent(path) as (fd, name, ext):
        if ext != ".md":
            raise DocumentError("metadata initialization supports Markdown only")
        raw = workspace.raw(fd, name)
        if digest(raw) != expected:
            raise DocumentError("revision conflict; read the current document")
        text = raw.decode("utf-8")
        # Bind exact intended insertion, edition, path and original bytes. Placeholder
        # is never written: the timestamp is assigned at the actual controlled save.
        planned = candidate(text, edition, "CONTROLLED_SAVE_TIMESTAMP")
        payload = json.dumps(["metadata-init-v1", path, expected, digest(planned.encode())],
                             ensure_ascii=True, separators=(",", ":")).encode()
        plan_sha = digest(payload)
        result = {"schema_version": 1, "plan_sha256": plan_sha, "previous_revision": expected,
                  "internal_revision": "rev.1", "baseline": "first_controlled_not_historical",
                  "applied": False, "timestamp_policy": "assigned at controlled save"}
        if not apply:
            return result
        if expected_plan != plan_sha:
            raise DocumentError("reviewed plan mismatch; no write applied")
        if not workspace.history_enabled:
            raise DocumentError("metadata initialization requires explicitly enabled private recovery history")
        if digest(workspace.raw(fd, name)) != expected:
            raise DocumentError("revision conflict before snapshot")
        snapshot = history.save(workspace, path, raw)
        if digest(workspace.raw(fd, name)) != expected:
            raise DocumentError("revision conflict before write")
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        stamp = now.isoformat(timespec="seconds").replace("+00:00", "Z")
        final = candidate(text, edition, stamp)
        controlled(final, now)
        encoded = final.encode()
        if not metadata.evaluate(encoded, now=now)["ok"]:
            raise DocumentError("baseline metadata validation failed")
        if digest(workspace.raw(fd, name)) != expected:
            raise DocumentError("revision conflict before write")
        workspace.write(fd, name, encoded, replace=True)
        if workspace.raw(fd, name) != encoded:
            raise DocumentError("baseline save readback failed; inspect state before retry")
        result.update(applied=True, revision=digest(encoded), snapshot_revision=snapshot,
                      last_edited=stamp, readback_verified=True)
        return result
