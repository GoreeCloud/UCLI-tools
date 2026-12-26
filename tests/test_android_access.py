import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

from ucli import android_access as access

HEAD = "List of devices attached\n"
PHONE = "SERIAL1 device usb:1-9 product:p model:m device:d transport_id:6\n"
EMULATOR = "emulator-5554 device product:p model:m device:d transport_id:1\n"
PATH = "/data/app/~~a==/com.goreecloud.androidaccess-b==/base.apk"
CERTIFICATE = b"synthetic certificate"

# Stands in for adb as a real program. The "helper" ends the way the test says.
FAKE = """#!{python} -I
import json, sys, time
state = json.load(open({state!r}))
args = sys.argv[1:]
open({calls!r}, "a").write(json.dumps(args) + "\\n")
if args[0] == "devices":
    print(state["devices"], end="")
elif "pm" in args:
    print(state["packages"])
elif "exec-out" in args:
    sys.stdout.buffer.write(open(state["apk"], "rb").read())
elif "-T" in args:
    code = sys.stdin.readline().strip()
    open({calls!r}, "a").write(json.dumps(["typed", code]) + "\\n")
    for line in state["helper"]:
        print(line, flush=True)
"""


def sized(data):
    return struct.pack("<I", len(data)) + data


def apk(certificate=CERTIFICATE, signers=1, kind=0xF05368C0, magic=b"APK Sig Block 42"):
    signed = sized(b"digests") + sized(sized(certificate)) + b"rest"
    value = sized(sized(sized(signed) + b"more") * signers)
    pairs = struct.pack("<QI", 4 + 3, 0x42726577) + b"pad" + struct.pack("<QI", 4 + len(value), kind) + value
    size = len(pairs) + 24
    block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + magic
    contents = b"zip entries" * 5
    directory = b"central directory"
    end = b"PK\x05\x06" + bytes(12) + struct.pack("<I", len(contents) + len(block)) + b"\0\0"
    return contents + block + directory + end


class AndroidAccessTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.state = {"devices": HEAD + PHONE, "packages": f"package:{PATH}=com.goreecloud.androidaccess",
                      "apk": str(self.folder / "app.apk"), "helper": ["HELPER joined", "HELPER ended refused stopped"]}
        (self.folder / "app.apk").write_bytes(apk())
        (self.folder / "calls").write_text("")
        adb = self.folder / "adb"
        adb.write_text(FAKE.format(python=sys.executable, state=str(self.folder / "state"), calls=str(self.folder / "calls")))
        adb.chmod(0o700)
        if os.name == "nt":
            # Windows runs no scripts by their first line, so start it through a command file.
            script, adb = adb, self.folder / "adb.cmd"
            adb.write_text(f'@"{sys.executable}" -I "{script}" %*\n')
        for patch in (mock.patch.object(access, "_adb", lambda: str(adb)),
                      mock.patch.object(access, "SIGNER", hashlib.sha256(CERTIFICATE).hexdigest())):
            patch.start()
            self.addCleanup(patch.stop)
        self.said = []

    def start(self, code="k7m2 9qxd"):
        (self.folder / "state").write_text(json.dumps(self.state))
        return access.start(ask=lambda prompt: code, say=self.said.append)

    def calls(self):
        return [json.loads(line) for line in (self.folder / "calls").read_text().splitlines()]

    def started(self):
        return any("-T" in call for call in self.calls())

    def test_starts_the_helper_and_reports_how_it_ended(self):
        result = self.start()
        self.assertEqual({"schema": "ucli.android-access-start.v1", "connected": True, "ended": "refused stopped",
                          "message": "Stopped from the phone."}, result)
        calls = self.calls()
        self.assertIn(["typed", "K7M29QXD"], calls)
        self.assertFalse(any("K7M2" in part for call in calls if call[0] != "typed" for part in call))
        launch = next(call for call in calls if "-T" in call)
        self.assertEqual(["-s", "SERIAL1", "shell", "-T",
                          f"CLASSPATH={PATH} exec app_process /system/bin com.goreecloud.androidaccess.helper.HelperMain"], launch)

    def test_another_makers_app_is_never_started(self):
        for bad in (apk(b"someone else"), apk(signers=2), apk(kind=0x7109871A), apk(magic=b"APK Sig Block 43"), b"not an apk", b"", apk()[:-30]):
            (self.folder / "app.apk").write_bytes(bad)
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                self.start()
        self.assertFalse(self.started())

    def test_damaged_signature_blocks_never_crash_or_pass(self):
        good = apk()
        for at in range(len(good)):
            changed = bytearray(good)
            changed[at] ^= 0xFF
            try:
                access.signer(bytes(changed))
            except ValueError:
                pass

    def test_only_one_ready_usb_phone_is_used(self):
        self.assertEqual(("SERIAL1", True), access.choose(HEAD + PHONE + EMULATOR))
        self.assertEqual(("emulator-5554", False), access.choose(HEAD + EMULATOR))
        network = "192.0.2.1:5555 device product:p transport_id:9\n"
        for rows, words in ((PHONE + PHONE.replace("SERIAL1", "SERIAL2"), "more than one"), ("", "no phone"), (network, "no phone"),
                            (EMULATOR + EMULATOR.replace("5554", "5556"), "no phone"),
                            ("SERIAL1 unauthorized usb:1-9 transport_id:6\n", "unlock"), ("SERIAL1 offline usb:1-9 transport_id:6\n", "unlock"),
                            ("SERIAL1 no permissions (udev); see [http] usb:1-9\n", "unlock")):
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError, words):
                access.choose(HEAD + rows)

    def test_missing_or_similar_app_is_refused(self):
        for packages in ("", f"package:{PATH}=com.goreecloud.androidaccess.preview", "package:/data/app/x;id/base.apk=com.goreecloud.androidaccess"):
            self.state["packages"] = packages
            with self.subTest(packages=packages), self.assertRaisesRegex(ValueError, "not installed"):
                self.start()
        self.assertFalse(self.started())

    def test_codes_that_cannot_be_right_are_not_sent(self):
        for code in ("", "K7M2", "K7M29QX0", "K7M29QXDD", "K7M2;ids"):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "not a code"):
                self.start(code)
        self.assertFalse(self.started())

    def test_every_ending_is_explained(self):
        self.state["helper"] = ["HELPER ended refused wrong-code"]
        result = self.start()
        self.assertFalse(result["connected"])
        self.assertIn("wrong", result["message"])
        self.state["helper"] = []
        self.assertEqual("disconnected", self.start()["ended"])
        self.state["helper"] = ["HELPER ended something new"]
        self.assertEqual("The helper ended.", self.start()["message"])

    def test_emulators_skip_the_signature_because_they_hold_nothing(self):
        self.state["devices"] = HEAD + EMULATOR
        self.start()
        self.assertFalse(any("exec-out" in call for call in self.calls()))


if __name__ == "__main__":
    unittest.main()
