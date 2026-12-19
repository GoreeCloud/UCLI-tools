#!/usr/bin/env python3
"""Qualification-only client; no arbitrary uploads, deletes, sharing or deployment."""
import argparse
import hashlib
import json
import os
import re
import secrets
import ssl
import urllib.error
import urllib.request
from urllib.parse import quote

PROJECT = "GoreeCloud AI APK Qualification"
LIVE = "https://opencloud.goreecloud.com"
LAB = "https://localhost:19200"
FIXTURE = b'{"format":"goreecloud-opencloud-qualification","synthetic":true}\n'


class Refused(RuntimeError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_auth(fd):
    if fd < 3:
        raise Refused("use a separate approved credential descriptor")
    with os.fdopen(fd, "rb") as stream:
        value = stream.read(4097).rstrip(b"\n")
    if len(value) > 4096 or not re.fullmatch(rb"(Basic|Bearer) [A-Za-z0-9._~+/-]+=*", value):
        raise Refused("invalid credential descriptor format")
    return value.decode("ascii")


def client(origin, authorization, *, lab=False):
    if origin != (LAB if lab else LIVE):
        raise Refused("unapproved origin")
    if lab:
        with open("/proc/net/dev", encoding="ascii") as network:
            interfaces = [line.split(":", 1)[0].strip() for line in list(network)[2:]]
        if interfaces != ["lo"] or os.environ.get("PARENT_NETNS") in (None, os.readlink("/proc/self/ns/net")):
            raise Refused("lab mode requires the isolated loopback harness")
    context = ssl._create_unverified_context() if lab else ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                        urllib.request.HTTPSHandler(context=context))

    def call(method, path, *, body=None, headers=None):
        # All paths are constructed internally from validated, encoded scope IDs.
        request = urllib.request.Request(origin + path, data=body, method=method,
            headers={"Authorization": authorization, **(headers or {})})
        try:
            with opener.open(request, timeout=8) as response:
                data = response.read(256 * 1024 + 1)
                if len(data) > 256 * 1024:
                    raise Refused("oversized response")
                return response.status, data
        except urllib.error.HTTPError as error:
            error.close()
            return error.code, b""
        except OSError as error:
            raise Refused("transport unavailable; verify scope before retrying") from error
    return call


def json_result(call, path):
    status, body = call("GET", path)
    if status != 200:
        raise Refused(f"project admission read failed: HTTP {status}")
    try:
        obj = json.loads(body)
    except ValueError:
        raise Refused("unreadable project admission response") from None
    if not isinstance(obj, dict):
        raise Refused("invalid project admission response")
    return obj


def admit(call, project_id, publisher_id, viewer_id=None):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}\$[A-Za-z0-9_-]{1,100}", project_id):
        raise Refused("expected an exact OpenCloud project ID")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", publisher_id):
        raise Refused("expected an exact publisher subject ID")
    expected = {publisher_id: ["manager"]}
    if viewer_id is not None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", viewer_id) or viewer_id == publisher_id:
            raise Refused("expected an exact, separate viewer subject ID")
        expected[viewer_id] = ["viewer"]
    if json_result(call, "/graph/v1.0/me").get("id") != publisher_id:
        raise Refused("credential is not the reviewed publisher")
    listed = json_result(call, "/graph/v1.0/me/drives?$expand=root($expand=permissions)")
    if listed.get("@odata.nextLink") or not isinstance(listed.get("value"), list):
        raise Refused("project inventory is incomplete")
    matched = [d for d in listed["value"] if isinstance(d, dict) and d.get("name") == PROJECT]
    if len(matched) != 1:
        raise Refused("qualification project name is not unique")
    scope = matched[0]
    if scope.get("id") != project_id or scope.get("driveType") != "project":
        raise Refused("qualification project identity does not match")
    quota = scope.get("quota")
    if not isinstance(quota, dict) or quota.get("total") != 10 * 1024 * 1024:
        raise Refused("qualification quota is not the reviewed 10 MiB")
    root = scope.get("root")
    permissions = root.get("permissions") if isinstance(root, dict) else None
    if (not isinstance(root, dict) or root.get("permissions@odata.nextLink")
            or not isinstance(permissions, list) or len(permissions) != len(expected)):
        raise Refused("qualification project grants differ from review")
    actual = {}
    for grant in permissions:
        if not isinstance(grant, dict) or grant.get("link") is not None:
            raise Refused("qualification project grants differ from review")
        grantees = grant.get("grantedToIdentitiesV2") or grant.get("grantedToIdentities")
        if not isinstance(grantees, list) or len(grantees) != 1:
            raise Refused("qualification project principal unavailable")
        who = grantees[0]
        if (not isinstance(who, dict) or set(who) != {"user"} or not isinstance(who["user"], dict)
                or not isinstance(who["user"].get("id"), str)
                or who["user"]["id"] in actual):
            raise Refused("unexpected qualification project principal")
        actual[who["user"]["id"]] = grant.get("roles")
    if actual != expected:
        raise Refused("qualification project grants differ from review")
    root_id = root.get("id")
    if not isinstance(root_id, str) or not re.fullmatch(r"[A-Za-z0-9_$!-]{1,300}", root_id):
        raise Refused("qualification project root identity unavailable")
    return root_id


def run(call, project_id, publisher_id, *, viewer_id=None, apply=False):
    root_id = admit(call, project_id, publisher_id, viewer_id)
    children = json_result(call, "/graph/v1.0/drives/" + quote(project_id, safe="") +
                           "/items/" + quote(root_id, safe="") + "/children")
    if children.get("@odata.nextLink") or children.get("value") != []:
        raise Refused("qualification project is not independently verified empty")
    if not apply:
        return {"project": PROJECT, "write": False, "status": "ready-for-synthetic-file"}
    # Never PUT at an existing name. Create a fresh child collection once, under
    # the admitted exclusive-publisher project. Collision is a hard stop.
    folder = "rotation-cli-" + secrets.token_hex(16)
    path = "/dav/spaces/" + quote(project_id, safe="") + "/" + folder
    status, _ = call("MKCOL", path)
    if status != 201:
        raise Refused(f"dummy folder not created: HTTP {status}; do not retry automatically")
    target = path + "/fixture.json"
    missing, _ = call("GET", target)
    if missing != 404:
        raise Refused("new dummy file path was not proven empty")
    if admit(call, project_id, publisher_id, viewer_id) != root_id:
        raise Refused("qualification root changed after creating the dummy folder")
    status, _ = call("PUT", target, body=FIXTURE, headers={"Content-Type": "application/json"})
    if status != 201:
        raise Refused(f"dummy write not confirmed: HTTP {status}; check the project before retrying")
    status, content = call("GET", target)
    if status != 200 or content != FIXTURE:
        raise Refused("dummy file did not read back byte-for-byte")
    if admit(call, project_id, publisher_id, viewer_id) != root_id:
        raise Refused("qualification root changed after writing")
    return {"project": PROJECT, "fixture": folder + "/fixture.json", "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(), "write": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--publisher-id", required=True)
    parser.add_argument("--viewer-id", help="reviewed read-only subject in this test space")
    parser.add_argument("--auth-fd", required=True, type=int)
    parser.add_argument("--apply", action="store_true", help="create one bounded synthetic fixture")
    parser.add_argument("--lab", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        call = client(LAB if args.lab else LIVE, read_auth(args.auth_fd), lab=args.lab)
        print(json.dumps(run(call, args.project_id, args.publisher_id, viewer_id=args.viewer_id, apply=args.apply), sort_keys=True))
    except (Refused, OSError) as error:
        parser.exit(1, f"Qualification refused: {error if isinstance(error, Refused) else 'credential unavailable'}\n")


if __name__ == "__main__":
    main()
