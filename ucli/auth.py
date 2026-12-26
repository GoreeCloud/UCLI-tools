"""Read-only headless-authentication preflight; never handles credentials."""
import os
import stat
import subprocess
import sys

CREDS = "/usr/bin/systemd-creds"
TPM = "/dev/tpmrm0"
HOST_KEY = "/var/lib/systemd/credential.secret"
SECURE_BOOT = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"


def native_binary(path):
    """Metadata only; no PATH lookup or execution of candidate mount adapters."""
    try:
        s = os.stat(path)
        return (stat.S_ISREG(s.st_mode) and s.st_uid == 0
                and not s.st_mode & 0o022 and bool(s.st_mode & 0o111))
    except OSError:
        return False


def tpm_support():
    if not native_binary(CREDS):
        return "unavailable"
    try:
        result = subprocess.run(
            [CREDS, "--quiet", "has-tpm2"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=3, check=False, cwd="/",
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        )
        return "reported-supported" if result.returncode == 0 else "not-confirmed"
    except (OSError, subprocess.SubprocessError):
        return "not-confirmed"


def tpm_access():
    try:
        s = os.stat(TPM, follow_symlinks=False)
        if not stat.S_ISCHR(s.st_mode):
            return "not-confirmed"
        return ("permitted-by-access-check" if os.access(
            TPM, os.R_OK | os.W_OK, effective_ids=True,
            follow_symlinks=False) else "restricted")
    except FileNotFoundError:
        return "device-not-present"
    except (OSError, NotImplementedError):
        return "not-confirmed"


def host_key_metadata():
    """Never open or read the systemd host key."""
    try:
        s = os.stat(HOST_KEY, follow_symlinks=False)
        if (stat.S_ISREG(s.st_mode) and s.st_uid == 0
                and stat.S_IMODE(s.st_mode) == 0o400 and s.st_nlink == 1
                and s.st_size > 0):
            return "expected-metadata"
        return "unexpected-metadata"
    except FileNotFoundError:
        return "not-present"
    except OSError:
        return "not-confirmed"


def secure_boot():
    fd = None
    try:
        fd = os.open(SECURE_BOOT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return "unknown"
        # efivarfs prepends four attribute bytes to the single data byte.
        raw = os.read(fd, 6)
        if len(raw) == 5 and raw[4] in (0, 1):
            return "enabled" if raw[4] else "disabled"
    except OSError:
        pass
    finally:
        if fd is not None:
            os.close(fd)
    return "unknown"


def canary_gate(support, access, host_key):
    """Only a diagnostic disposition; never authorizes a root or user run."""
    if support == "unavailable":
        return "systemd-creds-unavailable"
    if access == "device-not-present":
        return "tpm-device-not-present"
    if support != "reported-supported":
        return "tpm-support-unconfirmed"
    if host_key == "not-present":
        return "existing-host-key-required"
    if host_key != "expected-metadata":
        return "host-key-metadata-unconfirmed"
    if access == "restricted":
        return "owner-admin-review-required"
    if access != "permitted-by-access-check":
        return "tpm-access-unconfirmed"
    return "synthetic-review-required"


def doctor():
    """No secrets, enrollment, mount, privilege elevation, or network calls."""
    result = {
        "schema_version": 2, "status": "unsupported",
        "tpm_canary_gate": "unsupported",
        "tpm_support": "not-confirmed", "tpm_access": "not-confirmed",
        "host_key_metadata": "not-confirmed", "secure_boot": "unknown",
        "native_rclone_present": False, "native_davfs_present": False,
        "credential_delivery": "not-tested", "mount_health": "not-tested",
        "production_authorized": False,
    }
    if not sys.platform.startswith("linux"):
        return result
    result.update(
        status="preflight-only", tpm_support=tpm_support(),
        tpm_access=tpm_access(), host_key_metadata=host_key_metadata(),
        secure_boot=secure_boot(),
        native_rclone_present=native_binary("/usr/bin/rclone"),
        native_davfs_present=native_binary("/usr/sbin/mount.davfs"),
    )
    result["tpm_canary_gate"] = canary_gate(result["tpm_support"], result["tpm_access"],
                                           result["host_key_metadata"])
    return result
