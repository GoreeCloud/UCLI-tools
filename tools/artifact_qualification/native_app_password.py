"""Parse only successful OpenCloud 9.1.1 CLI stdout; do not log it."""
import re

_USERNAME = re.compile(rb"[A-Za-z0-9_.-]{1,64}")
_PASSWORD = re.compile(rb"[\x21-\x7e]+(?: [\x21-\x7e]+)*")


def parse_created_app_password(stdout: bytes, username: str) -> bytes:
    """Return the raw app password, including its literal word separators."""
    failure = "unexpected app-password CLI response"
    try:
        user = username.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError(failure) from None
    if not _USERNAME.fullmatch(user) or len(stdout) > 4096:
        raise ValueError(failure)
    prefix = b"App token created for " + user + b"\n token: "
    if not stdout.startswith(prefix) or not stdout.endswith(b"\n"):
        raise ValueError(failure)
    password = stdout[len(prefix):-1]
    if not 8 <= len(password) <= 512 or not _PASSWORD.fullmatch(password):
        raise ValueError(failure)
    return password
