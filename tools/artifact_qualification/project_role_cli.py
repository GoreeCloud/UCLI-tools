#!/usr/bin/env python3
"""Test-space role handoff. Live permission writes are disabled in this draft."""
import argparse
import json
import re
from urllib.parse import quote

from project_fixture_cli import LAB, LIVE, PROJECT, Refused, client, json_result, read_auth

MANAGER = "312c0871-5ef7-4b3a-85b6-0e4074c64049"
VIEWER = "a8d5fe5e-96e3-418d-825b-534dbdf22b99"


def validate_ids(project_id, owner_id, publisher_id):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}\$[A-Za-z0-9_-]{1,100}", project_id):
        raise Refused("exact project ID required")
    if owner_id == publisher_id or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", x)
                                       for x in (owner_id, publisher_id)):
        raise Refused("two distinct verified subjects required")


def verify_principal(call, subject):
    if json_result(call, "/graph/v1.0/me").get("id") != subject:
        raise Refused("credential subject does not match reviewed account")


def verify_empty_project(call, project_id):
    listed = json_result(call, "/graph/v1.0/me/drives")
    if listed.get("@odata.nextLink") or not isinstance(listed.get("value"), list):
        raise Refused("incomplete project inventory")
    candidates = [d for d in listed["value"] if isinstance(d, dict) and d.get("name") == PROJECT]
    if len(candidates) != 1:
        raise Refused("qualification project name is not unique")
    drive = candidates[0]
    quota = drive.get("quota")
    if (drive.get("id") != project_id or drive.get("driveType") != "project"
            or not isinstance(quota, dict) or quota.get("total") != 10 * 1024 * 1024):
        raise Refused("qualification project identity or quota differs")
    root = drive.get("root")
    rid = root.get("id") if isinstance(root, dict) else None
    if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_$!-]{1,300}", rid):
        raise Refused("qualification project root ID unavailable")
    target = "/graph/v1.0/drives/" + quote(project_id, safe="") + "/items/" + quote(rid, safe="") + "/children"
    listing = json_result(call, target)
    if listing.get("@odata.nextLink") or listing.get("value") != []:
        raise Refused("qualification project is not verified empty")
    return rid


def permissions(call, base):
    response = json_result(call, base + "/permissions")
    grants = response.get("value")
    if response.get("@odata.nextLink") or not isinstance(grants, list):
        raise Refused("permission list incomplete")
    actual = {}
    for grant in grants:
        if not isinstance(grant, dict) or grant.get("link") is not None:
            raise Refused("unexpected permission")
        parties = grant.get("grantedToIdentitiesV2") or grant.get("grantedToIdentities")
        if parties is None:
            single = grant.get("grantedToV2") or grant.get("grantedTo")
            parties = [single] if isinstance(single, dict) else None
        if not isinstance(parties, list) or len(parties) != 1:
            raise Refused("permission principal missing")
        party = parties[0]
        if not isinstance(party, dict) or set(party) != {"user"} or not isinstance(party["user"], dict):
            raise Refused("group, link or unknown principals are not allowed")
        subject = party["user"].get("id")
        ident = grant.get("id")
        roles = grant.get("roles")
        if (not isinstance(subject, str) or subject in actual
                or not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9._$!:=+-]{1,300}", ident)
                or roles not in ([MANAGER], [VIEWER])):
            raise Refused("qualification permissions do not match the review")
        actual[subject] = (roles[0], ident)
    return actual


def expect_roles(call, base, expected):
    current = permissions(call, base)
    if {subject: role for subject, (role, _) in current.items()} != expected:
        raise Refused("unexpected role state; review before taking any action")
    return current


def mutate(call, method, url, data):
    status, _ = call(method, url, body=json.dumps(data).encode(),
                     headers={"Content-Type": "application/json"})
    if status not in (200, 201, 204):
        raise Refused(f"{method} role change not confirmed (HTTP {status}); read back before retrying")


def handoff(owner, publisher, project_id, owner_id, publisher_id, *, lab_apply=False):
    validate_ids(project_id, owner_id, publisher_id)
    base = "/graph/v1beta1/drives/" + quote(project_id, safe="") + "/root"
    verify_principal(owner, owner_id)
    verify_principal(publisher, publisher_id)
    root = verify_empty_project(owner, project_id)
    initial = expect_roles(owner, base, {owner_id: MANAGER})
    if not lab_apply:
        return {"project": PROJECT, "write": False, "status": "ready-for-role-review"}
    # Lab only: no email recipients, groups, links, access outside this project, or user creation.
    mutate(owner, "POST", base + "/invite", {
        "recipients": [{"@libre.graph.recipient.type": "user", "objectId": publisher_id}],
        "roles": [MANAGER],
    })
    if verify_empty_project(publisher, project_id) != root:
        raise Refused("project identity changed; stop before demotion")
    dual = expect_roles(publisher, base, {owner_id: MANAGER, publisher_id: MANAGER})
    if dual[owner_id] != initial[owner_id]:
        raise Refused("bootstrap grant changed; stop before demotion")
    mutate(publisher, "PATCH", base + "/permissions/" + quote(dual[owner_id][1], safe=""),
           {"roles": [VIEWER]})
    expect_roles(publisher, base, {owner_id: VIEWER, publisher_id: MANAGER})
    if verify_empty_project(publisher, project_id) != root:
        raise Refused("project identity changed after role handoff")
    return {"project": PROJECT, "write": True, "status": "isolated-role-handoff-verified"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--owner-id", required=True)
    parser.add_argument("--publisher-id", required=True)
    parser.add_argument("--owner-auth-fd", required=True, type=int)
    parser.add_argument("--publisher-auth-fd", required=True, type=int)
    parser.add_argument("--lab-apply", action="store_true", help="mutate only in the isolated local harness")
    args = parser.parse_args()
    try:
        if args.owner_auth_fd == args.publisher_auth_fd:
            raise Refused("distinct credential descriptors required")
        origin = LAB if args.lab_apply else LIVE
        owner = client(origin, read_auth(args.owner_auth_fd), lab=args.lab_apply)
        publisher = client(origin, read_auth(args.publisher_auth_fd), lab=args.lab_apply)
        print(json.dumps(handoff(owner, publisher, args.project_id,
                                 args.owner_id, args.publisher_id, lab_apply=args.lab_apply), sort_keys=True))
    except (Refused, OSError) as error:
        parser.exit(1, f"Role qualification refused: {error if isinstance(error, Refused) else 'credential unavailable'}\n")


if __name__ == "__main__":
    main()
