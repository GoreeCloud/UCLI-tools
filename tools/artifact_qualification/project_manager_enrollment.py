#!/usr/bin/env python3
"""Enroll a manager credential for the approved OpenCloud test project only."""
import argparse
import base64
import getpass
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import warnings
from urllib.parse import quote

from project_fixture_cli import LIVE, Refused, client
from project_role_cli import BINDING, MANAGER, bind_scope, expect_roles, verify_empty_project, verify_principal

NAME = "gcai-opencloud-qualification-manager"
FILENAME = "manager.cred"


def allowed_header(value):
    if len(value) > 4096 or not re.fullmatch(rb"(Basic|Bearer) [A-Za-z0-9._~+/-]+=*", value):
        raise Refused("credential format not supported")
    return value


def read_interactively():
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise Refused("enroll directly in your VPS terminal; never paste a secret into chat")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            choice = input("Credential type: 1 = OpenCloud app password, 2 = bearer token: ").strip()
            if choice == "1":
                user = input("OpenCloud manager username: ").strip()
                if not user or ":" in user:
                    raise Refused("expected the OpenCloud manager username")
                password = getpass.getpass("OpenCloud app password (hidden): ")
                if not password:
                    raise Refused("no app password entered")
                value = b"Basic " + base64.b64encode((user + ":" + password).encode())
            elif choice == "2":
                value = b"Bearer " + getpass.getpass("OpenCloud bearer token (hidden): ").encode()
            else:
                raise Refused("choose an app password or bearer token")
        except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
            raise Refused("secure terminal entry unavailable or canceled") from None
    return allowed_header(value)


def transform(action, payload):
    parameters = ["/usr/bin/systemd-creds", action, "--user", f"--name={NAME}"]
    if action == "encrypt":
        parameters.append("--with-key=host")
    result = subprocess.run(parameters + ["-", "-"], input=payload, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode != 0 or not result.stdout or len(result.stdout) > 16384:
        raise Refused("user-scoped credential encryption is unavailable")
    return result.stdout


def verify_manager(value, scope):
    call = client(LIVE, allowed_header(value).decode("ascii"))
    verify_principal(call, scope["owner_id"])
    verify_empty_project(call, scope["project_id"])
    base = "/graph/v1beta1/drives/" + quote(scope["project_id"], safe="") + "/root"
    expect_roles(call, base, {scope["owner_id"]: MANAGER})


def read_private(root):
    fd = os.open(root / FILENAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as reader:
        st = os.fstat(reader.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
            raise Refused("encrypted credential file is not private")
        data = reader.read(16385)
    if len(data) > 16384:
        raise Refused("encrypted credential file is oversized")
    return data


def store_new(root, ciphertext):
    fd, temporary = tempfile.mkstemp(prefix=".manager-", dir=root)
    try:
        with os.fdopen(fd, "wb") as writer:
            writer.write(ciphertext)
            writer.flush()
            os.fsync(writer.fileno())
        os.link(temporary, root / FILENAME)
    finally:
        os.unlink(temporary)
    rootfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(rootfd)
    finally:
        os.close(rootfd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("status", "enroll", "verify"))
    args = parser.parse_args()
    held = None
    try:
        held, scope = bind_scope(BINDING)
        if args.mode == "status":
            try:
                read_private(BINDING)
            except FileNotFoundError:
                print("Manager credential not enrolled.")
            else:
                print("Encrypted manager credential present; not decrypted.")
        elif args.mode == "verify":
            verify_manager(transform("decrypt", read_private(BINDING)), scope)
            print("Manager authorization and exact empty test project verified; nothing changed.")
        else:
            if os.path.lexists(BINDING / FILENAME):
                raise Refused("manager credential already enrolled; no overwrite")
            value = read_interactively()
            verify_manager(value, scope)
            store_new(BINDING, transform("encrypt", value))
            print("Manager credential verified and encrypted for this VPS user; no roles or files changed.")
    except (Refused, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Enrollment refused: {error if isinstance(error, Refused) else 'local credential operation failed'}\n")
    finally:
        if held is not None:
            os.close(held)


if __name__ == "__main__":
    main()
