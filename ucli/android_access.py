"""Start Android Access's read-only helper on one USB-connected phone.

The helper runs with ADB's rights, so this checks who made the installed app before it
starts anything from it. The phone decides everything else: its one-time code, the
person's yes, what may be read and when it ends.
"""
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

PACKAGE = "com.goreecloud.androidaccess"
HELPER = PACKAGE + ".helper.HelperMain"
SIGNER = "ca8e9dac833882bec41d98ad248dc7f7081aba505e74f865783ca2e1a2fedfeb"
CODE = re.compile(r"[A-HJKMNP-Z2-9]{8}")
MAX_APK = 256 * 1024 * 1024
ENDINGS = {
    "refused wrong-code": "The code was wrong, so the phone cancelled it. Get a new code and try again.",
    "refused no-offer": "The phone has no open code. Get a new code and try again.",
    "refused denied": "You chose not to allow it. Nothing was read.",
    "refused consent-expired": "The phone got no answer in time. Nothing was read.",
    "refused stopped": "Stopped from the phone.",
    "refused time-up": "The time you chose is over.",
    "refused unplugged": "The cable was unplugged.",
    "refused replaced": "The phone made a new code.",
    "refused cancelled": "Cancelled on the phone.",
    "app-unreachable": "Android Access closed on the phone.",
    "refused no-session": "Android Access restarted on the phone.",
}


def _adb():
    places = [Path(root) / "platform-tools" / "adb" for root in (os.environ.get("ANDROID_HOME"), Path.home() / "Android/Sdk") if root]
    found = next((str(p) for p in places if p.is_file() and os.access(p, os.X_OK)), None) or shutil.which("adb")
    if not found:
        raise ValueError("adb is missing: install the Android SDK platform tools")
    return found


def _run(command, seconds=20):
    try:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds)
    except subprocess.TimeoutExpired:
        raise ValueError("the phone did not answer in time") from None
    if done.returncode:
        raise ValueError("the phone refused a check; unlock it and try again")
    return done.stdout


def choose(listing):
    """One USB phone. An emulator only counts when there is no phone."""
    rows = [line.split() for line in listing.splitlines()[1:] if line.strip()]
    phones = [row for row in rows if any(field.startswith("usb:") for field in row[2:]) or len(row) > 1 and row[1] in ("unauthorized", "no")]
    phones = [row for row in phones if not row[0].startswith("emulator-")]
    if any(row[1] != "device" for row in phones):
        raise ValueError("unlock the phone and accept Android's question about USB debugging")
    if len(phones) > 1:
        raise ValueError("more than one phone is connected; leave only one plugged in")
    if phones:
        return phones[0][0], True
    emulators = [row[0] for row in rows if row[0].startswith("emulator-") and row[1] == "device"]
    if len(emulators) == 1:
        return emulators[0], False
    raise ValueError("no phone found; connect one by USB and turn on USB debugging")


def signer(apk):
    """SHA-256 of the certificate in the APK's v3 signature. Android already verified the signature itself."""
    end = apk.rfind(b"PK\x05\x06", max(0, len(apk) - 65557))
    if end < 0:
        raise ValueError("the installed app could not be read")
    directory = struct.unpack_from("<I", apk, end + 16)[0]
    if not 32 <= directory <= end or apk[directory - 16:directory] != b"APK Sig Block 42":
        raise ValueError("the installed app has no readable signature")
    size = struct.unpack_from("<Q", apk, directory - 24)[0]
    at, stop = directory - size, directory - 24
    if at < 8 or struct.unpack_from("<Q", apk, at - 8)[0] != size:
        raise ValueError("the installed app has no readable signature")

    def part(data, start=0):
        length = struct.unpack_from("<I", data, start)[0]
        if start + 4 + length > len(data):
            raise ValueError("the installed app has no readable signature")
        return data[start + 4:start + 4 + length], start + 4 + length

    try:
        while at < stop:
            length, kind = struct.unpack_from("<QI", apk, at)
            if length < 4 or at + 8 + length > stop:
                break
            if kind == 0xF05368C0:
                signers, _ = part(apk[at + 12:at + 8 + length])
                first, after = part(signers)
                if after != len(signers):
                    break  # More than one signer is never ours.
                signed, _ = part(first)
                _, next_part = part(signed)  # digests
                certificates, _ = part(signed, next_part)
                return hashlib.sha256(part(certificates)[0]).hexdigest()
            at += 8 + length
    except struct.error:
        pass
    raise ValueError("the installed app has no readable signature")


def _say(text):
    print(text, file=sys.stderr, flush=True)


def start(ask=input, say=_say):
    """Check the phone and app, hand over the code, then wait until the phone ends it."""
    adb = _adb()
    serial, phone = choose(_run([adb, "devices", "-l"]).decode("utf-8", "replace"))
    target = [adb, "-s", serial]
    paths = _run([*target, "shell", "pm", "list", "packages", "-f", "--user", "0", PACKAGE]).decode("utf-8", "replace").splitlines()
    path = next((m.group(1) for m in (re.fullmatch(r"package:(/data/app/[A-Za-z0-9_=~/.-]+/base\.apk)=" + re.escape(PACKAGE), line.strip()) for line in paths) if m), None)
    if path is None:
        raise ValueError("Android Access is not installed on this phone")
    if phone:
        say("Checking the app…")
        apk = _run([*target, "exec-out", "cat", path], 120)
        if len(apk) > MAX_APK or signer(apk) != SIGNER:
            raise ValueError("this Android Access was not signed by GoreeCloud, so nothing was started")
    say("On the phone, open Android Access and choose Connect your computer.")
    code = re.sub(r"[\s-]", "", ask("Phone code: ")).upper()
    if not CODE.fullmatch(code):
        raise ValueError("that is not a code: it has 8 letters and digits")
    child = subprocess.Popen([*target, "shell", "-T", f"CLASSPATH={path} exec app_process /system/bin {HELPER}"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    joined, ending = False, None
    try:
        child.stdin.write(code + "\n")
        child.stdin.flush()
        for line in child.stdout:
            line = line.strip()
            if line == "HELPER joined":
                joined = True
                say("Connected. Answer on the phone. Keep this open; Ctrl+C stops the helper.")
            elif line.startswith("HELPER ended "):
                ending = line[len("HELPER ended "):]
        child.wait(timeout=10)
    except KeyboardInterrupt:
        ending = "stopped here"
    except (BrokenPipeError, subprocess.TimeoutExpired):
        pass
    finally:
        # Closing the helper's input makes it leave and stop its work on the phone.
        if child.poll() is None:
            child.kill()
        child.wait()
        child.stdout.close()
        try:
            child.stdin.close()
        except BrokenPipeError:
            pass
    message = {"stopped here": "Stopped from this computer.", None: "The connection closed."}.get(ending) or ENDINGS.get(ending, "The helper ended.")
    say(message)
    return {"schema": "ucli.android-access-start.v1", "connected": joined, "ended": ending or "disconnected", "message": message}
