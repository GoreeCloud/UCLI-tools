"""Publish one verified build and keep the three-file limit, through an owner-local helper.

Connects the reviewed planner, transaction coordinator and journal to the
guarded gc-services commands. Linux only; one publisher host for each storage.
The server ignores its own conditions on create and delete, so nothing else may
write to the product folder while this runs. Never empties a trash folder.
"""
from contextlib import contextmanager
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

from . import headless, wiki
from .artifact_identity import identify, label
from .artifact_journal import PublisherJournal
from .artifact_log import UploadLog, entry
from .artifact_retention import Artifact, Plan, _digest, _inventory, _scope, plan, verify_final
from .artifact_signer import signers
from .artifact_transaction import Recovery, UncertainTransaction, execute
from .files import open_regular, regular

FILE_LIMIT = 64 * 1024 * 1024
FOLDER_FILES = 12
CALL_SECONDS = 150
SETTLE_SECONDS = 120
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")
KEYS = {"schema_version", "dav_root", "artifact_folder", "helper_sha256", "state_dir", "protected_sha256"}
OPTIONAL = {"approved_signers", "log_folder"}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _config(path):
    if sys.platform != "linux":
        raise ValueError("publishing supports Linux only")
    model = headless.decode(headless.private(path, 65536))
    if not isinstance(model, dict) or set(model) - OPTIONAL != KEYS or type(model["schema_version"]) is not int or model["schema_version"] != 1:
        raise ValueError("invalid publisher configuration")
    if not isinstance(model["dav_root"], str) or not headless.ROOT.fullmatch(model["dav_root"]):
        raise ValueError("invalid storage root")
    wiki.components(model["artifact_folder"])
    model.setdefault("approved_signers", [])
    if model.setdefault("log_folder", None) is not None:
        parts, artifacts = wiki.components(model["log_folder"]), wiki.components(model["artifact_folder"])
        if parts[:len(artifacts)] == artifacts:
            raise ValueError("the upload log must be outside the artifact folder")
    digests = [model["helper_sha256"]]
    for key in ("protected_sha256", "approved_signers"):
        digests += model[key] if isinstance(model[key], list) else [None]
    if any(not isinstance(value, str) or not wiki.SHA.fullmatch(value) for value in digests):
        raise ValueError("invalid digest in publisher configuration")
    state = Path(model["state_dir"]) if isinstance(model["state_dir"], str) else Path()
    if not state.is_absolute() or state.resolve(strict=True) != state:
        raise ValueError("state folder must be an absolute real folder")
    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("state folder must be private")
    return model, state


class _Helper(headless.Helper):
    FILE_LIMIT = FILE_LIMIT + 1024 * 1024

    def transfer(self, action, path, *options):
        with tempfile.TemporaryDirectory(prefix="ucli-publish-") as work:
            try:
                return self.run(["transfer", "opencloud", action, "--path", path, *options], CALL_SECONDS, work)
            except (RuntimeError, subprocess.SubprocessError):
                raise ValueError(f"storage {action} was refused or is uncertain") from None

    def names(self, path):
        with tempfile.TemporaryDirectory(prefix="ucli-publish-") as work:
            output = Path(work) / "listing"
            self.transfer("list", path, "--output", str(output))
            return headless.listing(wiki.bounded(output, wiki.MAX_BYTES))

    def read(self, path):
        with tempfile.TemporaryDirectory(prefix="ucli-publish-") as work:
            output = Path(work) / "content"
            meta = headless.decode(self.transfer("snapshot", path, "--output", str(output)))
            data = wiki.bounded(output, FILE_LIMIT)
        if (not isinstance(meta, dict) or set(meta) != {"etag", "file_id", "sha256", "size"}
                or meta["sha256"] != _sha(data) or meta["size"] != len(data)):
            raise ValueError("invalid storage receipt")
        return data, meta


def _create(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _folder(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("state folder must be private")
    return path


def _log(model, state, helper):
    return None if model["log_folder"] is None else UploadLog(state / "log", model["dav_root"], model["log_folder"], helper)


class Publisher:
    """Adapter for artifact_transaction.execute, bound to one product folder."""

    def __init__(self, config, platform, product, helper=None):
        model, state = _config(config)
        _scope(platform, product)
        self.platform, self.product = platform, product
        self.path = f"{model['dav_root']}/{model['artifact_folder']}/{platform}/{product}"
        self.protected = frozenset(model["protected_sha256"])
        self.approved = frozenset(model["approved_signers"])
        self.signers = {}
        if helper is None:
            helper = _Helper(model["dav_root"], model["helper_sha256"], Path.home())
            helper.version()
        self.helper = helper
        self.journal = PublisherJournal(_folder(state / "journal"), platform, product)
        self.value = None
        self.kept = _folder(_folder(state / "recovery") / f"{platform}.{product}")
        self.stage = None
        self.staged = None
        self.scheme = None
        self.pending, self.begin = self.journal.pending, self.journal.begin
        self.log = _log(model, state, helper)
        self.completed_at = None
        self.unlogged = False

    def note(self, value, gone=None):
        """Save the log entry before the transaction closes, so an interruption cannot lose it."""
        self.completed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        removed = value.retired if gone is None else gone
        if self.log and (removed or (value.incoming and gone is None)):
            try:
                self.log.queue(entry(value, self.completed_at, _plan_digest(value), _brief(value.incoming) if value.incoming and gone is None else None,
                                     [_brief(a) for a in removed], stopped=gone is not None))
            except (OSError, ValueError):
                # The folder is already right. Say that the entry is missing, but do not leave the upload open.
                self.unlogged = True

    def finish(self, digest):
        self.note(self.value)
        self.journal.finish(digest)

    @contextmanager
    def lock(self, platform, product):
        with self.journal.lock(platform, product):
            yield

    def _receipt(self, name, data, file_id="", etag=""):
        if not NAME.fullmatch(name):
            raise ValueError("unsupported file name")
        scheme, identity, build = identify(name, data)
        if self.scheme not in (None, (scheme, identity)):
            raise ValueError("files belong to different apps or use different version styles")
        self.scheme = (scheme, identity)
        digest = _sha(data)
        if name.lower().endswith(".apk"):
            try:
                self.signers[digest] = signers(data)
            except ValueError:
                # A damaged stored file must not hide the state of the folder.
                if not file_id:
                    raise
                self.signers[digest] = ()
        return Artifact(self.platform, self.product, name, build, len(data), digest, file_id, etag, True,
                        bool(file_id) and digest in self.protected)

    def inventory(self):
        names = self.helper.names(self.path)
        if any(kind != "file" for kind in names.values()):
            raise ValueError("product folder has a subfolder; sort it by hand first")
        if len(names) > FOLDER_FILES:
            raise ValueError("product folder has too many files; sort it by hand first")
        items = []
        for name in sorted(names):
            data, meta = self.helper.read(f"{self.path}/{name}")
            items.append(self._receipt(name, data, meta["file_id"], meta["etag"]))
        if self.helper.names(self.path) != names:
            raise ValueError("product folder changed while reading")
        return items, True

    def take(self, file, work):
        """Copy the new build into a private stage so later steps use the same bytes."""
        source, info = regular(file)
        if not 0 < info.st_size <= FILE_LIMIT:
            raise ValueError("file is empty or over 64 MiB")
        with open_regular(source, info) as stream:
            data = stream.read(FILE_LIMIT + 1)
        if len(data) != info.st_size:
            raise ValueError("file changed while reading")
        self.stage = Path(work) / "build"
        _create(self.stage, data)
        self.staged = self._receipt(source.name, data)
        if self.signers.get(self.staged.sha256) == ():
            raise ValueError("package has no v2 or v3 signature")
        return self.staged

    def verify_stage(self, artifact):
        if self.stage is None:
            raise ValueError("no staged build")
        return self._receipt(artifact.name, wiki.bounded(self.stage, FILE_LIMIT))

    def prepare_recovery(self, artifact):
        target = self.kept / artifact.sha256
        if not target.exists():
            data, meta = self.helper.read(f"{self.path}/{artifact.name}")
            if (meta["file_id"], meta["etag"], meta["sha256"]) != (artifact.file_id, artifact.etag, artifact.sha256):
                raise ValueError("file changed before the recovery copy")
            _create(target, data)
        receipt = Recovery(artifact, artifact.sha256)
        if not self.verify_recovery(receipt):
            raise ValueError("recovery copy does not match")
        return receipt

    def verify_recovery(self, receipt):
        data = wiki.bounded(self.kept / receipt.receipt, FILE_LIMIT)
        return _sha(data) == receipt.artifact.sha256 and len(data) == receipt.artifact.size

    def retire(self, receipt):
        artifact = receipt.artifact
        with tempfile.TemporaryDirectory(prefix="ucli-publish-") as work:
            result = headless.decode(self.helper.transfer(
                "delete", f"{self.path}/{artifact.name}", "--backup", str(Path(work) / "backup"),
                "--expected-etag", artifact.etag, "--expected-id", artifact.file_id,
                "--confirm-write", "--confirm-delete", "--accept-nonatomic-delete"))
        if not isinstance(result, dict) or result.get("status") != "verified_absent" or result.get("backup_sha256") != artifact.sha256:
            raise ValueError("removal not confirmed")

    def publish(self, artifact):
        result = headless.decode(self.helper.transfer(
            "upload", f"{self.path}/{artifact.name}", "--input", str(self.stage),
            "--confirm-write", "--accept-nonatomic-create"))
        if not isinstance(result, dict) or result.get("status") != "verified_created" or result.get("sha256") != artifact.sha256:
            raise ValueError("upload not confirmed")

    def drop_old_recovery(self, retired):
        wanted = {artifact.sha256 for artifact in retired}
        for entry in self.kept.iterdir():
            if wiki.SHA.fullmatch(entry.name) and entry.name not in wanted and stat.S_ISREG(entry.lstat().st_mode):
                entry.unlink()


def _brief(artifact):
    return {"name": artifact.name, **label(artifact.name, artifact.build), "bytes": artifact.size, "sha256": artifact.sha256}


def _signer(publisher, value):
    """Compare the new package's certificate with the newest one already stored."""
    if value.incoming is None or value.incoming.sha256 not in publisher.signers:
        return {}
    new = publisher.signers[value.incoming.sha256]
    stored = [a for a in value.retained + value.retired if a != value.incoming]
    newest = max(stored, key=lambda a: a.build, default=None)
    same = None if newest is None else publisher.signers[newest.sha256] == new
    result = {"signer": {"certificate_sha256": list(new), "compared_with": newest.name if newest else None,
                         "same_as_newest": same, "change_approved": same is False and set(new) <= publisher.approved}}
    if same is False and publisher.signers[newest.sha256]:
        result["warning"] = f"signed with a different key than {newest.name}; it cannot update an installed copy of that build"
    elif same is False:
        result["warning"] = f"the signing key of {newest.name} could not be read, so the keys were not compared"
    return result


def _plan_digest(value):
    return hashlib.sha256(json.dumps(asdict(value), sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def _prepare(publisher, file, work):
    with publisher.lock(publisher.platform, publisher.product):
        if publisher.pending():
            raise ValueError("an earlier upload is unresolved; run artifact publish-status")
        incoming = None if str(file) == "-" else publisher.take(file, work)
        items, complete = publisher.inventory()
    return plan(publisher.platform, publisher.product, items, complete=complete, incoming=incoming)


def _describe(value, status):
    return {"schema_version": 1, "kind": "artifact-publish", "status": status, "platform": value.platform,
            "product": value.product, "plan_sha256": _plan_digest(value),
            "upload": _brief(value.incoming) if value.incoming else None,
            "move_to_trash": [_brief(a) for a in value.retired], "keep": [_brief(a) for a in value.retained if a != value.incoming],
            "signature_checked": False}


def publish_plan(config, platform, product, file, helper=None):
    """Read-only. A file of "-" plans a cleanup without an upload."""
    publisher = Publisher(config, platform, product, helper)
    with tempfile.TemporaryDirectory(prefix="ucli-publish-") as work:
        value = _prepare(publisher, file, work)
        return {"ok": True, **_describe(value, "preview"), **_signer(publisher, value)}


def publish(config, platform, product, file, expected_plan_sha256, apply=False, helper=None):
    """Carry out exactly the reviewed plan, or stop."""
    publisher = Publisher(config, platform, product, helper)
    with tempfile.TemporaryDirectory(prefix="ucli-publish-") as work:
        value = _prepare(publisher, file, work)
        if _plan_digest(value) != expected_plan_sha256:
            raise ValueError("folder or file differs from the reviewed plan; make a new plan")
        signer = _signer(publisher, value)
        if apply is not True:
            return {"ok": True, **_describe(value, "preview"), **signer}
        if signer.get("warning") and not signer["signer"]["change_approved"]:
            raise ValueError(signer["warning"] + "; add its certificate to approved_signers if this is intended")
        result = {**_describe(value, "published" if value.incoming else "within-limit"), **signer}
        publisher.value = value
        try:
            digest = execute(publisher, value, approved=True)
        except UncertainTransaction:
            return {"ok": False, **result, "status": "uncertain",
                    "next": "wait two minutes, then run artifact publish-status; do not upload again"}
    if value.retired:
        publisher.drop_old_recovery(value.retired)
    return {"ok": True, **result, "inventory_sha256": digest, "files_in_folder": len(value.retained),
            "completed_at": publisher.completed_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "recovery_copies": [str(publisher.kept / a.sha256) for a in value.retired], **_send(publisher)}


def _send(publisher):
    if publisher.log is None:
        return {}
    sent = publisher.log.send()
    return {"log": {**sent, "status": "entry-not-saved"} if publisher.unlogged else sent}


def publish_log(config, apply=False, helper=None):
    """Show the log entries that still wait on this computer, or send them."""
    model, state = _config(config)
    if model["log_folder"] is None:
        raise ValueError("no log_folder in the publisher configuration")
    if helper is None:
        helper = _Helper(model["dav_root"], model["helper_sha256"], Path.home())
        helper.version()
    log = _log(model, state, helper)
    entries = [item for _, item in log.entries()]
    result = {"schema_version": 1, "kind": "artifact-upload-log", "entries": entries}
    if apply is not True:
        return {"ok": not entries, **result, "log": {"status": "waiting" if entries else "written", "folder": log.folder, "waiting": len(entries)}}
    sent = log.send()
    return {"ok": not sent["waiting"], **result, "log": sent}


def _restore(intent):
    raw = intent["plan"]
    items = {key: tuple(Artifact(**a) for a in raw[key]) for key in ("retained", "retired")}
    incoming = Artifact(**raw["incoming"]) if raw["incoming"] else None
    return Plan(**{**raw, **items, "incoming": incoming})


def _state(publisher, value):
    """Compare the live folder with an unresolved plan. Changes nothing."""
    items, complete = publisher.inventory()
    live = _inventory(publisher.platform, publisher.product, items, complete)
    try:
        return "finished", verify_final(value, live, complete=True), live
    except ValueError:
        pass
    before = {a for a in value.retained + value.retired if a != value.incoming}
    if set(live) <= before and before - set(live) <= set(value.retired):
        return ("not-started" if set(live) == before else "stopped-before-upload",
                _digest(publisher.platform, publisher.product, live), live)
    return "needs-a-person", None, live


def _pending(publisher):
    intent, _ = publisher.journal.inspect()
    return None if intent is None else _restore(intent)


def publish_status(config, platform, product, helper=None):
    publisher = Publisher(config, platform, product, helper)
    with publisher.lock(platform, product):
        value = _pending(publisher)
        if value is None:
            return {"ok": True, "status": "clear"}
        state, _, live = _state(publisher, value)
        return {**_describe(value, state), "ok": False, "in_folder_now": [_brief(a) for a in live]}


def publish_resolve(config, platform, product, apply=False, helper=None):
    """Close an unresolved upload only when the live folder proves what happened."""
    publisher = Publisher(config, platform, product, helper)
    with publisher.lock(platform, product):
        value = _pending(publisher)
        if value is None:
            return {"ok": True, "status": "clear"}
        if time.time() - publisher.journal.changed() < SETTLE_SECONDS:
            raise ValueError("a request may still be running; wait two minutes")
        state, digest, live = _state(publisher, value)
        result = {**_describe(value, state), "in_folder_now": [_brief(a) for a in live]}
        if state == "needs-a-person":
            return {**result, "ok": False}
        if apply is not True:
            return {**result, "ok": True, "resolved": False}
        publisher.value = value
        if state == "finished":
            publisher.finish(digest)
        else:
            publisher.note(value, [a for a in value.retired if a not in live])
            publisher.journal.abandon(digest)
        result = {**result, "ok": not publisher.pending(), "resolved": True}
    return {**result, **_send(publisher)}
