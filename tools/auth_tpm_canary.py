#!/usr/bin/env python3
"""Owner-run, synthetic-only systemd TPM credential delivery rehearsal.

No real credentials, installed service, boot changes, mount or network access.
Run reviewed source from a trusted root-controlled location with explicit consent.
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CREDS = "/usr/bin/systemd-creds"
RUN = "/usr/bin/systemd-run"
PYTHON = "/usr/bin/python3"
CTL = "/usr/bin/systemctl"
NAME = "gc-auth-synthetic-canary"
HOST_KEY = "/var/lib/systemd/credential.secret"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
# The credential contains only random test bytes. No actual user input is accepted.
VERIFY = (
    "import hashlib,hmac,os,sys;"
    "p=os.path.join(os.environ['CREDENTIALS_DIRECTORY'],"
    "'gc-auth-synthetic-canary');"
    "f=open(p,'rb');b=f.read(33);f.close();"
    "sys.exit(0 if len(b)==32 and hmac.compare_digest("
    "hashlib.sha256(b).hexdigest(),sys.argv[1]) else 1)"
)


def execute(argv, timeout, data=None):
    kw = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
          "env": ENV, "cwd": "/", "timeout": timeout, "check": False}
    if data is None:
        kw["stdin"] = subprocess.DEVNULL
    else:
        kw["input"] = data
    return subprocess.run(argv, **kw).returncode


def root_key_ready():
    try:
        s = os.stat(HOST_KEY, follow_symlinks=False)
    except OSError:
        return False
    return (stat.S_ISREG(s.st_mode) and s.st_uid == 0
            and stat.S_IMODE(s.st_mode) == 0o400 and s.st_nlink == 1
            and s.st_size > 0)


def seal_command(path):
    return [CREDS, "--with-key=host+tpm2", "--tpm2-pcrs=7",
            "--name=" + NAME, "encrypt", "-", str(path)]


def decrypt_command(path):
    return [CREDS, "--name=" + NAME, "decrypt", str(path), "-"]


def service_command(path, digest, unit):
    return [RUN, "--system", "--quiet", "--wait", "--collect",
            "--unit=" + unit, "--service-type=exec",
            "--property=DynamicUser=yes",
            "--property=NoNewPrivileges=yes",
            "--property=CapabilityBoundingSet=",
            "--property=AmbientCapabilities=",
            "--property=UMask=0077",
            "--property=PrivateNetwork=yes",
            "--property=IPAddressDeny=any",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--property=SystemCallFilter=~@network-io",
            "--property=SystemCallErrorNumber=EPERM",
            "--property=PrivateDevices=yes",
            "--property=PrivateTmp=yes",
            "--property=ProtectKernelTunables=yes",
            "--property=ProtectKernelModules=yes",
            "--property=ProtectKernelLogs=yes",
            "--property=ProtectControlGroups=yes",
            "--property=ProtectClock=yes",
            "--property=RestrictNamespaces=yes",
            "--property=RestrictRealtime=yes",
            "--property=RestrictSUIDSGID=yes",
            "--property=LockPersonality=yes",
            "--property=MemoryDenyWriteExecute=yes",
            "--property=SystemCallArchitectures=native",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes",
            "--property=LimitCORE=0",
            "--property=MemoryMax=48M",
            "--property=TasksMax=64",
            "--property=MemorySwapMax=0",
            "--property=CPUQuota=25%",
            "--property=TimeoutStartSec=15s",
            "--property=RuntimeMaxSec=15s",
            "--property=TimeoutStopSec=5s",
            "--property=Restart=no",
            "--property=KillMode=control-group",
            "--property=StandardInput=null",
            "--property=StandardOutput=null",
            "--property=StandardError=null",
            "--property=LoadCredentialEncrypted=" + NAME + ":" + str(path),
            PYTHON, "-I", "-B", "-c", VERIFY, digest]


def corrupt_ciphertext(raw):
    data = bytearray(base64.b64decode(b"".join(raw.split()), validate=True))
    if not 32 <= len(data) <= 32768:
        raise ValueError("invalid encrypted test envelope")
    data[-1] ^= 1
    return base64.b64encode(data) + b"\n"


def unit_absent(unit):
    # Read only the fixed LoadState property, never logs or service output.
    result = subprocess.run(
        [CTL, "--system", "show", "--property=LoadState", "--value", unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env=ENV, cwd="/", timeout=5, check=False)
    return result.returncode == 0 and result.stdout == b"not-found\n"


def wait_absent(unit, seconds=5):
    deadline = time.monotonic() + seconds
    while True:
        if unit_absent(unit):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


class CleanupUnverified(RuntimeError):
    pass


def deliver(path, digest):
    # Refuse an existing name, even though random names should not collide.
    unit = NAME + "-" + secrets.token_hex(8) + ".service"
    if not unit_absent(unit):
        return False
    completed = False
    try:
        completed = execute(service_command(path, digest, unit), 40) == 0
    finally:
        # Every outcome, including timeout/OS error, must be reconciled.
        # No retry, reset-failed, wildcard, arbitrary PID or other unit.
        try:
            collected = wait_absent(unit)
            if not collected:
                stopped = execute([CTL, "--system", "stop", unit], 12) == 0
                if not stopped or not wait_absent(unit):
                    raise CleanupUnverified()
                # A run requiring corrective stop is not a passing delivery.
                completed = False
        except (OSError, subprocess.SubprocessError) as e:
            raise CleanupUnverified() from e
    return completed


def rehearsal(directory, data, result):
    original = Path(directory) / "synthetic.cred"
    corrupt = Path(directory) / "corrupt.cred"
    digest = hashlib.sha256(data).hexdigest()
    if execute(seal_command(original), 30, data) != 0:
        return "seal-failed"
    result["sealed"] = True
    if execute(decrypt_command(original), 30) != 0:
        return "direct-decrypt-failed"
    if not deliver(original, digest):
        return "delivery-failed"
    result["service_delivery"] = True
    with original.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        return "envelope-too-large"
    corrupt.write_bytes(corrupt_ciphertext(raw))
    if execute(decrypt_command(corrupt), 30) == 0:
        return "tamper-not-rejected"
    result["tamper_rejected"] = True
    if not deliver(original, digest):
        return "positive-recovery-failed"
    result["positive_recovery"] = True
    return "synthetic-pass"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apply-synthetic", action="store_true",
                   help="explicitly authorize ephemeral synthetic TPM test")
    args = p.parse_args(argv)
    result = {"schema_version": 1, "status": "not-run", "sealed": False,
              "service_delivery": False, "tamper_rejected": False,
              "positive_recovery": False, "reboot_tested": False,
              "production_authorized": False, "cleanup_verified": False}
    if not args.apply_synthetic:
        print(json.dumps(result))
        return 2
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        result["status"] = "owner-root-required"
        print(json.dumps(result))
        return 1
    os.umask(0o077)
    try:
        if not root_key_ready():
            result["status"] = "existing-host-key-required"
        elif execute([CREDS, "--quiet", "has-tpm2"], 5) != 0:
            result["status"] = "tpm-not-confirmed"
        else:
            # /run is volatile on supported systems; refuse a persistent root.
            if execute(["/usr/bin/findmnt", "-n", "-M", "/run",
                        "-t", "tmpfs"], 5) != 0:
                result["status"] = "volatile-run-required"
            else:
                with tempfile.TemporaryDirectory(prefix=NAME+"-", dir="/run") as d:
                    result["status"] = rehearsal(d, secrets.token_bytes(32), result)
                if os.path.lexists(d):
                    raise CleanupUnverified()
                # Only full success proves both unit collection checks and
                # the removal of the private synthetic directory.
                result["cleanup_verified"] = result["status"] == "synthetic-pass"
    except CleanupUnverified:
        result["status"] = "cleanup-unverified"
    except (OSError, ValueError, subprocess.SubprocessError):
        result["status"] = "test-refused-or-failed"
    print(json.dumps(result))
    return 0 if result["status"] == "synthetic-pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
