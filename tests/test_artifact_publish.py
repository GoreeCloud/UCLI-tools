import contextlib
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from ucli import artifact_log
from ucli import artifact_publish as p
from ucli.artifact_identity import android, identify, label
from ucli.artifact_signer import V2, V3, signers
from ucli.cli import main

ROOT = "/dav/spaces/synthetic/GoreeCloud"


def field(*parts):
    data = b"".join(parts)
    return struct.pack("<I", len(data)) + data


def sign(data, certificates=(b"key",), number=V2, extra=b"", more=()):
    """Add a signing block that names these certificates. The signature itself is not real."""
    pairs = b""
    for scheme, names in ((number, certificates), *more):
        rows = b"".join(field(field(field(), field(field(c)), field()), field(), field()) for c in names)
        value = struct.pack("<I", scheme) + field(rows) + extra
        pairs += struct.pack("<Q", len(value)) + value
    size = struct.pack("<Q", len(pairs) + 24)
    end = data.rfind(b"PK\x05\x06")
    (at,) = struct.unpack_from("<I", data, end + 16)
    block = size + pairs + size + b"APK Sig Block 42"
    return data[:at] + block + data[at:end + 16] + struct.pack("<I", at + len(block)) + data[end + 20:]


def apk(package="com.example.app", code=5, major=0, utf8=False, filler=b"", element="manifest", key=b"key"):
    words = ["versionCode", "versionCodeMajor", "package", element, package]
    offsets, body = b"", b""
    for word in words:
        offsets += struct.pack("<I", len(body))
        raw = word.encode()
        body += bytes((len(word), len(raw))) + raw + b"\0" if utf8 else struct.pack("<H", len(word)) + word.encode("utf-16-le") + b"\0\0"
    body += b"\0" * (-len(body) % 4)
    strings = struct.pack("<HHI5I", 1, 28, 28 + len(offsets) + len(body), len(words), 0, 0x100 if utf8 else 0, 28 + len(offsets), 0) + offsets + body
    resources = struct.pack("<HHI2I", 0x180, 8, 16, 0x0101021B, 0x01010576)
    rows = [struct.pack("<3IHBBI", 0xFFFFFFFF, 0, 0xFFFFFFFF, 8, 0, 0x10, code)]
    if major:
        rows.append(struct.pack("<3IHBBI", 0xFFFFFFFF, 1, 0xFFFFFFFF, 8, 0, 0x10, major))
    rows.append(struct.pack("<3IHBBI", 0xFFFFFFFF, 2, 4, 8, 0, 3, 4))
    start = struct.pack("<HHI2I", 0x102, 16, 36 + 20 * len(rows), 1, 0xFFFFFFFF) + struct.pack("<2I6H", 0xFFFFFFFF, 3, 20, 20, len(rows), 0, 0, 0) + b"".join(rows)
    data = strings + resources + start
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        # A fixed date keeps the same input byte-identical between calls.
        for name, content in (("AndroidManifest.xml", struct.pack("<HHI", 3, 8, 8 + len(data)) + data), ("filler", filler)):
            archive.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), content)
    return sign(out.getvalue(), (key,)) if key else out.getvalue()


class IdentityTests(unittest.TestCase):
    def test_android(self):
        for utf8 in (False, True):
            self.assertEqual(android(apk(code=71, utf8=utf8)), ("com.example.app", 71))
        self.assertEqual(android(apk(code=1, major=2))[1], (2 << 32) + 1)
        self.assertEqual(identify("App-0.1.0-dev-build5-abc.apk", apk()), ("android-version-code", "com.example.app", 5))
        self.assertEqual(identify("App-debug.apk", apk())[2], 5)

    def test_android_refusals(self):
        good = apk()
        cut = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(good)) as archive:
            manifest = archive.read("AndroidManifest.xml")
        bad = [b"", b"PK", good[:60], apk(code=0), apk(element="other"), apk(package="x y")]
        for size in range(0, len(manifest), 7):
            cut = io.BytesIO()
            with zipfile.ZipFile(cut, "w") as archive:
                archive.writestr("AndroidManifest.xml", manifest[:size])
            bad.append(cut.getvalue())
        for data in bad:
            with self.assertRaises(ValueError):
                android(data)
        with self.assertRaisesRegex(ValueError, "differs"):
            identify("App-build6.apk", good)

    def test_names(self):
        self.assertEqual(identify("tool-build12-linux.tar.gz", b"x"), ("build-number", None, 12))
        old, new = identify("ui-1.9.10.tgz", b"")[2], identify("ui-1.10.0.tgz", b"")[2]
        self.assertLess(old, new)
        self.assertEqual(identify("tool-0.4.0-71c2eaa-linux-amd64.tar.gz", b"")[0], "version")
        for name in ("tool.tgz", "tool-1.0.0-rc1.tgz", "tool-1.0.0.tgz.sha256", "a-1.0.0-2.0.0.tgz",
                     "a-build1-build2.tgz", "tool-1.0.0.1.tgz", "rebuild7.tgz", "a-1.0.tgz"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                identify(name, b"")

    def test_stage_order(self):
        names = ["t-0.1.0-dev.2-0ac2ab8.tar.gz", "t-0.1.0-dev.15.tar.gz", "t-0.1.0-alpha.1.tgz", "t-0.1.0-beta.3.tgz", "t-0.1.0-RC.1.tgz",
                 "t-0.1.0.tgz", "t-0.1.1-dev.0.tgz", "t-0.2.0-dev.1.tgz", "t-1.0.0-dev.1.tgz"]
        orders = [identify(name, b"")[2] for name in names]
        self.assertEqual(orders, sorted(set(orders)))
        self.assertEqual(identify(names[1], b"")[2], identify("t-0.1.0-dev.15-0ac2ab8-linux-amd64-recovery.tar.gz", b"")[2])
        self.assertEqual([label(name, 1) for name in names[1:6:4]], [{"version": "0.1.0-dev.15"}, {"version": "0.1.0"}])
        self.assertEqual((label("t-build4.tgz", 4), label("t-1.0.0.apk", 7)), ({"build": 4}, {"build": 7}))

    def test_unclear_stages(self):
        for name in ("t-1.0.0-dev.tgz", "t-1.0.0-dev-3.tgz", "t-1.0.0-dev.3.4.tgz", "t-1.0.0-dev.03.tgz", "t-1.0.0-dev.3a.tgz",
                     "t-1.0.0-dev.3-beta.1.tgz", "t-1.0.0-preview.3.tgz", "t-dev.3-1.0.0.tgz", "t-1.0.0-dev.1234567.tgz",
                     "preview-t-1.0.0-dev.3.tgz", "t-1.0.0-dev.3.tar.gz.sha256", "t-1.0.0-dev.3_1.tgz"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                identify(name, b"")


class SignerTests(unittest.TestCase):
    def test_certificates(self):
        plain, digest = apk(key=None), lambda value: hashlib.sha256(value).hexdigest()
        self.assertEqual(signers(plain), ())
        self.assertEqual(signers(sign(plain)), (digest(b"key"),))
        self.assertEqual(signers(sign(plain, (b"b", b"a"), V3)), tuple(sorted((digest(b"a"), digest(b"b")))))
        self.assertEqual(signers(sign(plain, number=0x1234)), ())
        self.assertEqual(android(sign(plain)), android(plain))

    def test_newest_scheme_is_used(self):
        data = sign(apk(key=None), (b"old",), more=((V3, (b"new",)),))
        self.assertEqual(signers(data), (hashlib.sha256(b"new").hexdigest(),))
        with self.assertRaises(ValueError):
            signers(sign(apk(key=None), more=((V2, (b"key",)),)))

    def test_damaged_blocks_are_refused(self):
        good = apk()
        start = good.rfind(b"APK Sig Block 42")
        for data in (b"", good[:-1], good + b"x", sign(apk(key=None), ()), sign(apk(key=None), (b"",)), sign(apk(key=None), extra=b"x"),
                     good[:start - 8] + b"\xff" * 8 + good[start:], good[:start - 8] + bytes(8) + good[start:]):
            with self.assertRaises(ValueError):
                signers(data)
        for at in range(start - 80, start):
            damaged = good[:at] + bytes([good[at] ^ 0xFF]) + good[at + 1:]
            try:
                self.assertIsInstance(signers(damaged), tuple)
            except ValueError:
                pass


class Storage:
    """Synthetic helper that behaves like the guarded storage commands."""

    def __init__(self):
        self.files, self.serial, self.trash, self.calls, self.fault = {}, 0, [], [], {}

    def put(self, name, data):
        self.serial += 1
        self.files[name] = (data, f'"tag{self.serial}"', f"id{self.serial}")

    def names(self, path):
        assert path == ROOT + "/Artifacts/Android/sample"
        return {name: "folder" if value is None else "file" for name, value in self.files.items()}

    def read(self, path):
        data, tag, number = self.files[path.rsplit("/", 1)[1]]
        return data, {"etag": tag, "file_id": number, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}

    def transfer(self, action, path, *options):
        name, given = path.rsplit("/", 1)[1], dict(zip(options[::2], options[1::2]))
        self.calls.append((action, name))
        fault = self.fault.get(action)
        if fault == "before":
            raise ValueError("synthetic refusal")
        if action == "delete":
            data, tag, number = self.files[name]
            if (given["--expected-etag"], given["--expected-id"]) != (tag, number):
                raise ValueError("synthetic revision change")
            self.trash.append(name)
            del self.files[name]
            result = {"status": "verified_absent", "backup_sha256": hashlib.sha256(data).hexdigest()}
        else:
            if name in self.files:
                raise ValueError("synthetic conflict")
            data = Path(given["--input"]).read_bytes()
            self.put(name, data if fault != "corrupt" else data + b"!")
            result = {"status": "verified_created", "sha256": hashlib.sha256(data).hexdigest()}
        if fault == "after":
            raise ValueError("synthetic lost reply")
        if fault == "stop":
            raise KeyboardInterrupt
        return json.dumps(result).encode()


@unittest.skipUnless(sys.platform == "linux", "Linux publisher only")
class PublishTests(unittest.TestCase):
    storage = Storage

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.state = self.base / "state"
        self.state.mkdir(mode=0o700)
        self.config = self.base / "config.json"
        self.store = self.storage()
        for code in (3, 4, 5):
            self.store.put(f"App-build{code}.apk", apk(code=code, filler=bytes([code])))
        self.new = self.build(6)
        self.configure()
        patch = mock.patch.object(p, "SETTLE_SECONDS", 0)
        patch.start()
        self.addCleanup(patch.stop)

    def configure(self, **changes):
        model = {"schema_version": 1, "dav_root": ROOT, "artifact_folder": "Artifacts", "helper_sha256": "0" * 64,
                 "state_dir": str(self.state), "protected_sha256": [], **changes}
        self.config.unlink(missing_ok=True)
        self.config.write_text(json.dumps(model))
        self.config.chmod(0o600)

    def build(self, code, name=None, **options):
        path = self.base / (name or f"App-build{code}.apk")
        path.write_bytes(apk(code=code, filler=bytes([code]), **options))
        return path

    def plan(self, file=None):
        return p.publish_plan(self.config, "Android", "sample", file or self.new, helper=self.store)

    def publish(self, file=None, digest=None, apply=True):
        file = file or self.new
        return p.publish(self.config, "Android", "sample", file, digest or self.plan(file)["plan_sha256"], apply, helper=self.store)

    def status(self):
        return p.publish_status(self.config, "Android", "sample", helper=self.store)

    def resolve(self, apply=True):
        return p.publish_resolve(self.config, "Android", "sample", apply, helper=self.store)

    def builds(self):
        return sorted(self.store.files)

    def test_preview_changes_nothing(self):
        result = self.plan()
        self.assertEqual(([a["build"] for a in result["move_to_trash"]], [a["build"] for a in result["keep"]], result["upload"]["build"]), ([3], [4, 5], 6))
        self.assertEqual(self.publish(apply=False)["status"], "preview")
        self.assertEqual((self.store.calls, len(self.store.files)), ([], 3))

    def test_publish_keeps_three_and_recovery_copy(self):
        result = self.publish()
        self.assertEqual((result["ok"], result["status"], result["files_in_folder"]), (True, "published", 3))
        self.assertEqual(self.builds(), ["App-build4.apk", "App-build5.apk", "App-build6.apk"])
        self.assertEqual(self.store.calls, [("delete", "App-build3.apk"), ("upload", "App-build6.apk")])
        self.assertEqual(Path(result["recovery_copies"][0]).read_bytes(), apk(code=3, filler=b"\3"))
        self.assertEqual(self.status()["status"], "clear")
        second = self.publish(self.build(7))
        self.assertEqual(self.store.trash, ["App-build3.apk", "App-build4.apk"])
        kept = list((self.state / "recovery/Android.sample").iterdir())
        self.assertEqual([str(k) for k in kept], second["recovery_copies"])

    def test_first_uploads_remove_nothing(self):
        self.store.files.clear()
        for code in (6, 7, 8):
            self.assertEqual(self.publish(self.build(code))["move_to_trash"], [])
        self.assertEqual((len(self.store.files), self.store.trash), (3, []))

    def test_cleanup_without_upload(self):
        self.store.put("App-build6.apk", apk(code=6))
        result = self.publish("-")
        self.assertEqual((result["status"], self.store.trash, len(self.store.files)), ("within-limit", ["App-build3.apk"], 3))
        self.assertEqual(self.publish("-")["move_to_trash"], [])

    def test_product_name_with_a_space(self):
        with mock.patch.object(Storage, "names", lambda store, path: {n: "file" for n in store.files}):
            call = lambda function, *extra: function(self.config, "Android", "System Manager", *extra, helper=self.store)
            digest = call(p.publish_plan, self.new)["plan_sha256"]
            result = call(p.publish, self.new, digest, True)
            self.assertEqual((result["ok"], result["files_in_folder"], call(p.publish_status)["status"]), (True, 3, "clear"))
            self.assertIn("Android.System Manager", result["recovery_copies"][0])
        for name in ("System  Manager", " System", "System ", "a/b", "a\tb", "a\nb", "..", "x" * 65, "a ../b"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                p.publish_plan(self.config, "Android", name, self.new, helper=self.store)

    def test_size_limit(self):
        self.assertEqual(p.FILE_LIMIT, 64 * 1024 * 1024)
        with mock.patch.object(p, "FILE_LIMIT", self.new.stat().st_size - 1), self.assertRaisesRegex(ValueError, "64 MiB"):
            self.plan()

    def test_versions_with_stages(self):
        self.store.files.clear()
        for name in ("tool-0.1.0-dev.9-aaaaaaa.tgz", "tool-0.1.0-dev.10-bbbbbbb.tgz", "tool-0.1.0-dev.15-ccccccc.tgz"):
            self.store.put(name, name.encode())
        new = self.base / "tool-0.1.0-alpha.1-ddddddd.tgz"
        new.write_bytes(b"new")
        result = self.publish(new)
        self.assertEqual(([a["version"] for a in result["move_to_trash"]], result["upload"]["version"]), (["0.1.0-dev.9"], "0.1.0-alpha.1"))
        again = self.base / "tool-0.1.0-dev.16-eeeeeee.tgz"
        again.write_bytes(b"older stage")
        with self.assertRaisesRegex(ValueError, "newer"):
            self.plan(again)
        self.store.files.clear()
        for commit in ("aaaaaaa", "bbbbbbb"):
            self.store.put(f"tool-0.1.0-dev.1-{commit}.tgz", commit.encode())
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.plan("-")

    def test_same_key_is_reported(self):
        result = self.plan()
        self.assertEqual((result["signer"]["same_as_newest"], result["signer"]["compared_with"]), (True, "App-build5.apk"))
        self.assertNotIn("warning", result)
        self.assertNotIn("signer", self.plan("-"))
        self.store.files.clear()
        self.assertIsNone(self.plan()["signer"]["same_as_newest"])

    def test_different_key_warns_and_stops(self):
        other = self.build(6, key=b"other")
        result = self.plan(other)
        self.assertIn("App-build5.apk", result["warning"])
        self.assertFalse(result["signer"]["change_approved"])
        self.assertIn("warning", self.publish(other, apply=False))
        with self.assertRaisesRegex(ValueError, "different key"):
            self.publish(other)
        self.assertEqual((self.store.calls, self.status()["status"]), ([], "clear"))
        self.configure(approved_signers=[hashlib.sha256(b"third").hexdigest()])
        with self.assertRaisesRegex(ValueError, "different key"):
            self.publish(other)
        self.configure(approved_signers=[hashlib.sha256(b"other").hexdigest()])
        result = self.publish(other)
        self.assertEqual((result["ok"], result["signer"]["change_approved"], "warning" in result), (True, True, True))

    def test_only_the_newest_stored_key_counts(self):
        self.store.put("App-build3.apk", apk(code=3, key=b"old key"))
        self.store.put("App-build4.apk", apk(code=4, key=None))
        self.assertTrue(self.plan()["signer"]["same_as_newest"])
        self.assertTrue(self.publish()["ok"])

    def test_unreadable_stored_key_stops_an_upload(self):
        for data in (apk(code=5, key=None), apk(code=5) + b"x"):
            self.store.files.pop("App-build5.apk")
            with mock.patch("ucli.artifact_publish.identify", side_effect=lambda name, _: ("android-version-code", "app", int(name[9]))):
                self.store.put("App-build5.apk", data)
                result = self.plan()
                self.assertIn("could not be read", result["warning"])
                with self.assertRaisesRegex(ValueError, "could not be read"):
                    self.publish()
        self.assertEqual(self.store.calls, [])

    def test_unsigned_package_is_refused(self):
        with self.assertRaisesRegex(ValueError, "no v2 or v3"):
            self.plan(self.build(6, key=None))

    def test_order_uses_content_not_name(self):
        self.store.files.clear()
        for name, code in (("z-old.apk", 1), ("m.apk", 2), ("a-new.apk", 9)):
            self.store.put(name, apk(code=code, filler=name.encode()))
        self.assertEqual(self.plan(self.build(10))["move_to_trash"][0]["name"], "z-old.apk")

    def test_refused_builds(self):
        text = self.base / "note.txt"
        text.write_text("x")
        empty = self.base / "App-build9.apk"
        empty.write_bytes(b"")
        link = self.base / "link.apk"
        link.symlink_to(self.new)
        cases = [self.build(5, "Again.apk"), self.build(2), self.build(7, "Other.apk", package="com.example.other"),
                 self.build(8, "App-build7.apk"), self.build(6, "bad name.apk"), text, empty, link, self.base / "absent.apk"]
        for path in cases:
            with self.subTest(path=path.name), self.assertRaises((ValueError, OSError)):
                self.plan(path)
        self.assertEqual(self.store.calls, [])

    def test_unclear_folders_are_refused(self):
        original = dict(self.store.files)
        for name, data in (("App-build5.apk.sha256", b"x"), ("sub", None), ("Copy-debug.apk", apk(code=5, filler=b"z")),
                           ("Other.apk", apk(package="com.example.other", code=2)), ("notes-1.0.0.tgz", b"x")):
            with self.subTest(name=name):
                self.store.files = dict(original)
                if data is None:
                    self.store.files[name] = None
                else:
                    self.store.put(name, data)
                with self.assertRaises(ValueError):
                    self.plan()
        self.store.files = {f"App-{n}.apk": (b"", "", "") for n in range(p.FOLDER_FILES + 1)}
        with self.assertRaisesRegex(ValueError, "too many"):
            self.plan()

    def test_protected_build_is_never_removed(self):
        self.configure(protected_sha256=[hashlib.sha256(self.store.files["App-build3.apk"][0]).hexdigest()])
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.plan()

    def test_changed_folder_or_file_needs_a_new_plan(self):
        digest = self.plan()["plan_sha256"]
        self.store.put("App-build4.apk", apk(code=4, filler=b"other"))
        with self.assertRaisesRegex(ValueError, "new plan"):
            self.publish(digest=digest)
        digest = self.plan()["plan_sha256"]
        self.new.write_bytes(apk(code=6, filler=b"other"))
        with self.assertRaisesRegex(ValueError, "new plan"):
            self.publish(digest=digest)
        self.assertEqual(self.store.calls, [])

    def test_failed_removal_leaves_everything_and_can_be_closed(self):
        self.store.fault["delete"] = "before"
        self.assertEqual((self.publish()["status"], len(self.store.files)), ("uncertain", 3))
        self.assertEqual(self.status()["status"], "not-started")
        with self.assertRaisesRegex(ValueError, "unresolved"):
            self.plan()
        self.assertFalse(self.resolve(apply=False)["resolved"])
        self.assertEqual(self.status()["status"], "not-started")
        self.assertTrue(self.resolve()["resolved"])
        self.store.fault.clear()
        self.assertTrue(self.publish()["ok"])

    def test_failed_upload_after_removal_can_be_finished_later(self):
        self.store.fault["upload"] = "before"
        self.assertFalse(self.publish()["ok"])
        self.assertEqual((self.builds(), self.status()["status"]), (["App-build4.apk", "App-build5.apk"], "stopped-before-upload"))
        recovery = self.state / "recovery/Android.sample" / hashlib.sha256(apk(code=3, filler=b"\3")).hexdigest()
        self.assertTrue(recovery.exists())
        self.resolve()
        self.store.fault.clear()
        self.assertEqual((self.publish()["ok"], len(self.store.files)), (True, 3))

    def test_lost_reply_after_success_is_recognized(self):
        self.store.fault["upload"] = "after"
        self.assertEqual(self.publish()["status"], "uncertain")
        self.assertEqual(self.status()["status"], "finished")
        self.assertEqual((self.resolve()["status"], self.status()["status"], len(self.store.files)), ("finished", "clear", 3))

    def test_wrong_bytes_or_other_writer_need_a_person(self):
        self.store.fault["upload"] = "corrupt"
        self.assertEqual(self.publish()["status"], "uncertain")
        self.assertEqual(self.status()["status"], "needs-a-person")
        result = self.resolve()
        self.assertFalse(result["ok"])
        self.assertEqual(self.status()["status"], "needs-a-person")
        self.assertEqual(len(self.store.calls), 2)

    def test_interruption_keeps_the_intent(self):
        self.store.fault["delete"] = "stop"
        with self.assertRaises(KeyboardInterrupt):
            self.publish()
        self.store.fault.clear()
        self.assertEqual(self.status()["status"], "stopped-before-upload")
        with self.assertRaisesRegex(ValueError, "unresolved"):
            self.publish(digest="0" * 64)

    def test_resolve_waits_for_a_running_request(self):
        self.store.fault["upload"] = "before"
        self.publish()
        with mock.patch.object(p, "SETTLE_SECONDS", 3600), self.assertRaisesRegex(ValueError, "wait"):
            self.resolve()

    def test_second_publisher_is_refused(self):
        publisher = p.Publisher(self.config, "Android", "sample", self.store)
        with publisher.lock("Android", "sample"), self.assertRaises(RuntimeError):
            self.plan()

    def test_unsafe_configuration_is_refused(self):
        for change in ({"dav_root": "/dav/spaces/x/Other"}, {"artifact_folder": "../up"}, {"helper_sha256": "x"},
                       {"state_dir": "relative"}, {"protected_sha256": ["x"]}, {"approved_signers": "x"}, {"approved_signers": ["x"]}, {"extra": 1}, {"schema_version": True}):
            with self.subTest(change=change):
                self.configure(**change)
                with self.assertRaises((ValueError, OSError)):
                    self.plan()
        self.configure()
        self.config.chmod(0o644)
        with self.assertRaises(ValueError):
            self.plan()
        self.config.chmod(0o600)
        self.state.chmod(0o755)
        with self.assertRaises(ValueError):
            self.plan()
        self.state.chmod(0o700)
        for platform, product in (("Phone", "sample"), ("Android", "../sample"), ("Android", "")):
            with self.assertRaises(ValueError):
                p.publish_plan(self.config, platform, product, self.new, helper=self.store)

    def test_cli_exit_codes(self):
        out, err = io.StringIO(), io.StringIO()
        real = p.Publisher
        with mock.patch.object(p, "Publisher", lambda c, a, b, helper=None: real(c, a, b, self.store)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["artifact", "publish-plan", str(self.config), "Android", "sample", str(self.new)]), 0)
            digest = json.loads(out.getvalue())["plan_sha256"]
            self.assertEqual(main(["artifact", "publish", str(self.config), "Android", "sample", str(self.new), digest]), 0)
            self.assertEqual(self.store.calls, [])
            self.store.fault["upload"] = "before"
            self.assertEqual(main(["artifact", "publish", str(self.config), "Android", "sample", str(self.new), digest, "--apply"]), 1)
            self.assertEqual(main(["artifact", "publish-status", str(self.config), "Android", "sample"]), 1)
            self.assertEqual(main(["artifact", "publish-plan", str(self.config), "Android", "sample", str(self.new)]), 1)
        self.assertIn("unresolved", err.getvalue())


class LogStorage(Storage):
    """The same synthetic storage, with a second folder for the log."""

    def __init__(self):
        super().__init__()
        self.logs, self.log_fault, self.log_calls = Storage(), None, []

    def _is_log(self, path):
        return path.startswith(ROOT + "/Records/Uploads")

    def names(self, path):
        if not self._is_log(path):
            return super().names(path)
        if self.log_fault == "offline":
            raise ValueError("synthetic outage")
        return {name: "file" for name in self.logs.files}

    def read(self, path):
        return self.logs.read(path) if self._is_log(path) else super().read(path)

    def transfer(self, action, path, *options):
        if not self._is_log(path):
            return super().transfer(action, path, *options)
        name, given = path.rsplit("/", 1)[1], dict(zip(options[::2], options[1::2]))
        self.log_calls.append(action)
        fault, self.log_fault = self.log_fault, None if self.log_fault in ("race", "after") else self.log_fault
        if fault == "race":
            data = self.logs.files[name][0]
            self.logs.put(name, data.replace(b"Times are UTC.", b"Times are UTC. A person added this."))
        if action == "replace":
            data, tag, number = self.logs.files[name]
            if (given["--expected-etag"], given["--expected-id"]) != (tag, number):
                raise ValueError("synthetic revision change")
        elif action != "upload" or name in self.logs.files:
            raise ValueError("synthetic conflict")
        data = Path(given["--input"]).read_bytes()
        self.logs.put(name, data)
        if fault == "after":
            raise ValueError("synthetic lost reply")
        return json.dumps({"sha256": hashlib.sha256(data).hexdigest()}).encode()


@unittest.skipUnless(sys.platform == "linux", "Linux publisher only")
class LogTests(unittest.TestCase):
    storage = LogStorage
    build, plan, publish, status, resolve = (getattr(PublishTests, name) for name in ("build", "plan", "publish", "status", "resolve"))

    def configure(self, **changes):
        PublishTests.configure(self, **{"log_folder": "Records/Uploads", **changes})

    def setUp(self):
        PublishTests.setUp(self)
        clock = mock.patch.object(p.time, "strftime", side_effect=lambda form, _=None: self.now if form.endswith("Z") else self.now[:-1] + "+00:00")
        self.now = "2026-12-26T01:15:01Z"
        clock.start()
        self.addCleanup(clock.stop)

    def text(self, month="2026-12"):
        return self.store.logs.files[month + ".md"][0].decode()

    def waiting(self):
        return sorted(path.name for path in (self.state / "log/waiting").iterdir())

    def test_every_upload_is_written(self):
        result = self.publish()
        self.assertEqual(result["log"], {"status": "written", "folder": "Records/Uploads", "waiting": 0})
        first = self.text()
        for part in ("# Artifact uploads — December 2026\n", "| Internal document revision | rev.1 |", "| Last edited | 2026-12-26T01:15:01+00:00 |",
                     "### 2026-12-26 01:15 UTC — Android/sample\n", f"- Uploaded: `App-build6.apk`, build 6, {self.new.stat().st_size:,} bytes, SHA-256 `{result['upload']['sha256']}`\n",
                     f"- Moved to Trash: `App-build3.apk`, build 3, ", f"- Entry: `{result['plan_sha256'][:16]}`\n"):
            self.assertIn(part, first)
        self.now = "2026-12-26T02:00:00Z"
        self.publish(self.build(7))
        second = self.text()
        self.assertIn("| Internal document revision | rev.2 |", second)
        self.assertLess(second.index("App-build7.apk"), second.index("App-build6.apk"))
        self.assertTrue(second.endswith(first.split("newest first\n\n")[1]))
        self.assertEqual((self.waiting(), self.store.log_calls), ([], ["upload", "replace"]))

    def test_nothing_to_log(self):
        self.assertEqual(self.publish("-")["log"]["status"], "written")
        self.assertEqual((self.store.logs.files, self.plan().get("log")), ({}, None))
        self.publish(apply=False)
        self.assertEqual(self.store.logs.files, {})

    def test_cleanup_and_months(self):
        self.store.put("App-build6.apk", apk(code=6))
        self.publish("-")
        self.assertNotIn("Uploaded:", self.text())
        self.now = "2027-01-01T00:00:00Z"
        self.publish(self.build(7))
        self.assertIn("# Artifact uploads — January 2027", self.text("2027-01"))
        self.assertNotIn("App-build7", self.text())

    def test_outage_keeps_the_entry(self):
        self.store.log_fault = "offline"
        result = self.publish()
        self.assertEqual((result["ok"], result["log"]), (True, {"status": "waiting", "folder": "Records/Uploads", "waiting": 1}))
        shown = p.publish_log(self.config, helper=self.store)
        self.assertEqual((shown["ok"], shown["entries"][0]["upload"]["name"]), (False, "App-build6.apk"))
        self.assertFalse(p.publish_log(self.config, True, helper=self.store)["ok"])
        self.store.log_fault, self.now = None, "2026-12-26T03:00:00Z"
        self.assertEqual(self.publish(self.build(7))["log"]["status"], "written")
        self.assertTrue(self.text().index("App-build7.apk") < self.text().index("App-build6.apk"))
        self.assertEqual((self.waiting(), p.publish_log(self.config, helper=self.store)["ok"]), ([], True))

    def test_waiting_entry_can_be_sent_alone(self):
        self.store.log_fault = "offline"
        self.publish()
        self.store.log_fault = None
        self.assertEqual(p.publish_log(self.config, True, helper=self.store)["log"]["status"], "written")
        self.assertIn("App-build6.apk", self.text())

    def test_lost_reply_does_not_write_twice(self):
        self.store.log_fault = "after"
        self.assertEqual(self.publish()["log"]["status"], "written")
        self.assertEqual((self.text().count("- Entry:"), self.store.log_calls), (1, ["upload"]))

    def test_change_by_someone_else_is_kept(self):
        self.publish()
        self.store.log_fault, self.now = "race", "2026-12-26T02:00:00Z"
        self.assertEqual(self.publish(self.build(7))["log"]["status"], "written")
        self.assertIn("A person added this.", self.text())
        self.assertEqual(self.text().count("- Entry:"), 2)

    def test_unexpected_layout_is_not_touched(self):
        self.store.logs.put("2026-12.md", b"# Something else\n")
        self.assertEqual(self.publish()["log"]["status"], "waiting")
        self.assertEqual((self.text(), self.store.log_calls), ("# Something else\n", []))

    def test_interrupted_upload_is_logged_when_it_is_closed(self):
        self.store.fault["upload"] = "after"
        self.assertEqual(self.publish()["status"], "uncertain")
        self.assertEqual(self.store.logs.files, {})
        self.assertEqual(self.resolve()["log"]["status"], "written")
        self.assertIn("- Uploaded: `App-build6.apk`", self.text())

    def test_stopped_upload_logs_only_the_removal(self):
        self.store.fault["upload"] = "before"
        self.publish()
        self.resolve()
        text = self.text()
        self.assertNotIn("Uploaded:", text)
        self.assertIn("- Moved to Trash: `App-build3.apk`", text)
        self.assertIn("did not happen", text)
        self.store.fault.clear()
        self.assertTrue(self.publish()["ok"])
        self.assertEqual(self.text().count("- Entry:"), 2)

    def test_nothing_happened_logs_nothing(self):
        self.store.fault["delete"] = "before"
        self.publish()
        self.resolve()
        self.assertEqual((self.store.logs.files, self.waiting()), ({}, []))

    def test_crash_after_the_entry_was_saved(self):
        with mock.patch.object(p.PublisherJournal, "finish", side_effect=ValueError("synthetic")):
            self.assertEqual(self.publish()["status"], "uncertain")
        self.assertEqual(len(self.waiting()), 1)
        self.now = "2026-12-26T04:00:00Z"
        self.assertEqual(self.resolve()["status"], "finished")
        self.assertEqual((self.text().count("- Entry:"), self.waiting()), (1, []))

    def test_local_save_failure_does_not_leave_the_upload_open(self):
        with mock.patch.object(artifact_log.UploadLog, "queue", side_effect=OSError("full")):
            result = self.publish()
        self.assertEqual((result["ok"], result["log"]["status"], self.status()["status"]), (True, "entry-not-saved", "clear"))

    def test_busy_log_waits(self):
        log = p.Publisher(self.config, "Android", "sample", self.store).log
        with mock.patch.object(artifact_log, "LOCK_SECONDS", 0), log._lock():
            self.assertEqual(self.publish()["log"]["status"], "waiting")

    def test_unsafe_log_configuration(self):
        for folder in ("Artifacts", "Artifacts/Android/sample", "../up", "/abs", "", 5):
            with self.subTest(folder=folder), self.assertRaises((ValueError, OSError)):
                self.configure(log_folder=folder)
                self.plan()
        self.configure(log_folder=None)
        self.assertNotIn("log", self.publish())
        with self.assertRaises(ValueError):
            p.publish_log(self.config, helper=self.store)


class UnsupportedPlatformTests(unittest.TestCase):
    def test_other_platforms_refuse(self):
        with mock.patch.object(p.sys, "platform", "other"), self.assertRaises(ValueError):
            p.publish_plan("config", "Android", "sample", "file")


if __name__ == "__main__":
    unittest.main()
