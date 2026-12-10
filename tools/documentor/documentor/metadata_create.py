"""Opt-in, plan-bound creation of a new controlled Markdown document."""
import datetime as dt
import json
import os
from . import metadata
from .formats import DocumentError
from .metadata_edit import controlled
from .metadata_init import candidate
from .workspace import digest


def require_absent(fd, name):
    # Refuse any existing directory entry, including a dangling symlink.
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise DocumentError("target already exists; creation never overwrites")


def create(workspace, path, text, edition, apply=False, expected_plan=None):
    if apply != (expected_plan is not None):
        raise DocumentError("apply requires the reviewed plan digest; preview takes no plan digest")
    with workspace.lock(True), workspace.parent(path) as (fd, name, ext):
        if ext != ".md":
            raise DocumentError("controlled creation supports Markdown only")
        require_absent(fd, name)
        planned = candidate(text, edition, "CONTROLLED_SAVE_TIMESTAMP")
        source_sha = digest(text.encode())
        payload = json.dumps(["metadata-create-v1", path, source_sha, digest(planned.encode())],
                             ensure_ascii=True, separators=(",", ":")).encode()
        plan_sha = digest(payload)
        result = {"schema_version": 1, "source_sha256": source_sha, "plan_sha256": plan_sha,
                  "internal_revision": "rev.1", "applied": False,
                  "timestamp_policy": "assigned at controlled save"}
        if not apply:
            return result
        if expected_plan != plan_sha:
            raise DocumentError("reviewed plan mismatch; no write applied")
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        stamp = now.isoformat(timespec="seconds").replace("+00:00", "Z")
        final = candidate(text, edition, stamp)
        controlled(final, now)
        encoded = final.encode()
        if not metadata.evaluate(encoded, now=now)["ok"]:
            raise DocumentError("new document metadata validation failed")
        require_absent(fd, name)
        # Existing workspace primitive atomically links a temporary file into
        # an absent destination. Never use replacement for new documents.
        workspace.write(fd, name, encoded, replace=False)
        if workspace.raw(fd, name) != encoded:
            raise DocumentError("new document readback failed; inspect state before retry")
        result.update(applied=True, revision=digest(encoded), last_edited=stamp,
                      readback_verified=True)
        return result
