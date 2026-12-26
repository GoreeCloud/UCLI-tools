#!/usr/bin/python3
"""Send a build to the upload gate and run `ucli artifact publish` there.

    send.py plan PLATFORM PRODUCT FILE
    send.py publish PLATFORM PRODUCT FILE PLAN_SHA256
    send.py status PLATFORM PRODUCT
    send.py resolve PLATFORM PRODUCT

Put a product name with a space in quotes, such as "System Manager".
Use - as FILE to bring a folder back to three files. The SSH settings file is
~/.ssh/ucli-upload-gate.conf and must define the host `upload-gate`.
"""
import hashlib
from pathlib import Path
import subprocess
import sys

COUNTS = {"plan": 4, "publish": 5, "status": 3, "resolve": 3}


def call(request, data=b""):
    config = Path.home() / ".ssh/ucli-upload-gate.conf"
    return subprocess.run(["ssh", "-F", str(config), "-o", "BatchMode=yes", "upload-gate", request], input=data).returncode


def main(arguments, call=call):
    if not arguments or len(arguments) != COUNTS.get(arguments[0]) or any(not a or "%" in a for a in arguments[1:3]):
        print(__doc__, file=sys.stderr)
        return 2
    kind, scope = arguments[0], " ".join(a.replace(" ", "%20") for a in arguments[1:3])
    if kind in ("status", "resolve"):
        return call(f"{kind} {scope}")
    name = "-"
    if arguments[3] != "-":
        path = Path(arguments[3])
        data, name = path.read_bytes(), path.name
        code = call(f"put {name} {len(data)} {hashlib.sha256(data).hexdigest()}", data)
        if code:
            return code
    return call(" ".join([kind, scope, name, *arguments[4:]]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
