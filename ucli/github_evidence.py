"""Owner-local GitHub CI observation for UCLI's fixed protected repository."""
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import time

from . import evidence

REPO = "GoreeCloud/UCLI-tools"
REPO_ID = 1485687301
PREFIX = "repos/" + REPO
WORKFLOWS = (
    (442924499, ".github/workflows/ci.yml", {
        name: ("Run python -B -m unittest discover -s tests -v",)
        for name in ("verify (ubuntu-24.04)", "verify (windows-2025)", "verify (macos-15)")}),
    (442928433, ".github/workflows/adm.yml", {
        "ADM Linux amd64": ("Verify", "Exact consolidated ADM source package and rollback regression"),
        "ADM Linux arm64": ("Native ARM64 regression and race qualification", "Exact consolidated ADM source package and rollback regression")}),
    (442928434, ".github/workflows/documentor.yml", {
        "Documentor Linux tests": ("Run core tests", "Official MCP SDK qualification (isolated)", "Offline reproducible wheel qualification")}),
)
REQUIRED = frozenset(name for _, _, jobs in WORKFLOWS for name in jobs)
MAX_RESPONSE = 4 * 1024 * 1024
REQUEST_SECONDS = 15
OVERALL_SECONDS = 90

def reject():
    raise ValueError("CI observation refused: unavailable, changed, incomplete or invalid evidence")

def require(condition):
    if not condition:
        reject()

def identifier(value):
    require(type(value) is str and re.fullmatch(r"[1-9][0-9]{0,18}", value))
    return int(value)

def integer(value, expected):
    return type(value) is int and value == expected

def sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{40}", value) is not None

def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result)
        result[k] = v
    return result

def read_json(raw):
    require(len(raw) <= MAX_RESPONSE)
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                     parse_constant=lambda _: reject())
    require(type(obj) is dict)
    return obj

def trusted_gh():
    require(sys.platform.startswith("linux"))
    for path in (Path("/usr"), Path("/usr/bin"), Path("/usr/bin/gh")):
        info = path.lstat()
        require(info.st_uid == 0 and not info.st_mode & 0o022)
        require(stat.S_ISREG(info.st_mode) if path.name == "gh" else stat.S_ISDIR(info.st_mode))
    return "/usr/bin/gh"

def transport():
    """GET only; existing owner CLI authentication. No token reads or logging."""
    import pwd
    gh = trusted_gh()
    env = {"HOME": pwd.getpwuid(os.getuid()).pw_dir, "PATH": "/usr/bin:/bin",
           "LANG": "C.UTF-8", "GH_PROMPT_DISABLED": "1",
           "GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
           "GH_PAGER": "cat", "GIT_TERMINAL_PROMPT": "0"}
    overall = time.monotonic() + OVERALL_SECONDS
    def get(route):
        deadline = min(overall, time.monotonic() + REQUEST_SECONDS)
        require(deadline > time.monotonic())
        with subprocess.Popen([gh, "api", "--hostname", "github.com", "--method", "GET", PREFIX + route],
                              cwd="/", env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            try:
                data = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        require(remaining > 0 and bool(selector.select(remaining)))
                        chunk = os.read(proc.stdout.fileno(), min(65536, MAX_RESPONSE + 1 - len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                        require(len(data) <= MAX_RESPONSE)
                remaining = deadline - time.monotonic()
                require(remaining > 0 and proc.wait(timeout=remaining) == 0)
                require(time.monotonic() < deadline)
                result = read_json(data)
                require(time.monotonic() < deadline)
                return result
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
    return get

def branch_binding(item, revision, branch=None):
    require(item["sha"] == revision and integer(item["repo"]["id"], REPO_ID))
    if branch is not None:
        require(item["ref"] == branch)

def pull_binding(item, number, head, base, branch=None):
    require(integer(item["number"], number))
    branch_binding(item["head"], head, branch)
    branch_binding(item["base"], base, "main")
    name = item["head"]["ref"]
    require(type(name) is str and 0 < len(name) <= 255)
    return name

def policy(get):
    p = get("/branches/main/protection")
    checks = p["required_status_checks"]
    require(checks["strict"] is True and p["enforce_admins"]["enabled"] is True)
    contexts = checks["contexts"]
    require(type(contexts) is list and len(contexts) == len(REQUIRED) and set(contexts) == REQUIRED)
    entries = checks["checks"]
    require(type(entries) is list and len(entries) == len(REQUIRED))
    require(all(integer(x["app_id"], 15368) for x in entries))
    require({x["context"] for x in entries} == REQUIRED)
    return tuple(sorted((x["context"], x["app_id"]) for x in entries))

def snapshot(get, number, head, base):
    pr = get("/pulls/" + str(number))
    require(pr["state"] == "open")
    branch = pull_binding(pr, number, head, base)
    main = get("/git/ref/heads/main")
    require(main["ref"] == "refs/heads/main" and main["object"]["type"] == "commit" and main["object"]["sha"] == base)
    return branch, policy(get)

def run_binding(run, run_id, workflow_id, path, number, head, base, branch):
    require(integer(run["id"], run_id) and integer(run["workflow_id"], workflow_id))
    require(run["path"] == path and run["event"] == "pull_request")
    require(integer(run["repository"]["id"], REPO_ID) and integer(run["head_repository"]["id"], REPO_ID))
    require(run["head_sha"] == head and run["head_branch"] == branch)
    require(run["status"] == "completed" and run["conclusion"] == "success")
    links = run["pull_requests"]
    require(type(links) is list and len(links) == 1)
    pull_binding(links[0], number, head, base, branch)
    attempt = run["run_attempt"]
    require(type(attempt) is int and 1 <= attempt <= 1000)
    return attempt

def collect(get, pr, head, base, core_run, adm_run, documentor_run):
    """Validate supplied metadata; an injected reader never proves provider origin."""
    try:
        number = identifier(pr)
        ids = [identifier(x) for x in (core_run, adm_run, documentor_run)]
        require(sha(head) and sha(base) and head != base and len(set(ids)) == 3)
        branch, protection = snapshot(get, number, head, base)
        rows, job_ids = [], set()
        observed = []
        for run_id, (workflow_id, path, names) in zip(ids, WORKFLOWS):
            route = "/actions/runs/" + str(run_id)
            run = get(route)
            attempt = run_binding(run, run_id, workflow_id, path, number, head, base, branch)
            data = get(route + "/attempts/" + str(attempt) + "/jobs?per_page=100")
            jobs = data["jobs"]
            require(type(jobs) is list and 1 <= len(jobs) <= 100 and integer(data["total_count"], len(jobs)))
            seen = set()
            for job in jobs:
                jid = job["id"]
                require(type(jid) is int and jid > 0 and jid not in job_ids)
                job_ids.add(jid)
                require(integer(job["run_id"], run_id) and integer(job["run_attempt"], attempt) and job["head_sha"] == head)
                name = job["name"]
                require(type(name) is str and name not in seen)
                seen.add(name)
                if name not in names:
                    require(name not in REQUIRED)
                    continue
                require(job["status"] == "completed" and job["conclusion"] == "success")
                steps = job["steps"]
                require(type(steps) is list and 1 <= len(steps) <= 200)
                for needed in names[name]:
                    matches = [s for s in steps if s["name"] == needed]
                    require(len(matches) == 1 and matches[0]["status"] == "completed" and matches[0]["conclusion"] == "success")
                rows.append({"name": name, "source_sha": head, "status": "success", "run_id": str(run_id)})
            require(set(names) <= seen)
            require(run_binding(get(route), run_id, workflow_id, path, number, head, base, branch) == attempt)
            observed.append({"workflow_id": workflow_id, "run_id": str(run_id), "attempt": attempt})
        require(len(rows) == len(REQUIRED) and {r["name"] for r in rows} == REQUIRED)
        # A run already checked may be rerun while another workflow is read.
        # Re-observe the entire selected set before the final policy snapshot.
        for row, (workflow_id, path, _) in zip(observed, WORKFLOWS):
            run_id = identifier(row["run_id"])
            require(run_binding(get("/actions/runs/" + row["run_id"]), run_id,
                                workflow_id, path, number, head, base, branch) == row["attempt"])
        require(snapshot(get, number, head, base) == (branch, protection))
        record = {"schema_version": 1, "source_sha": head, "checks": sorted(rows, key=lambda r:r["name"])}
        result = evidence.validate_record(json.dumps(record), head, ",".join(sorted(REQUIRED)))
        return {"schema_version": 1, "kind": "ci-metadata-structural-validation", "repository": REPO,
                "pull_request": number, "expected_base": base, "required_checks_successful": result["required_checks_successful"],
                "provider_metadata_observed": False, "cryptographically_attested": False,
                "release_authorized": False, "runs": observed, "record": record}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError, subprocess.SubprocessError):
        reject()

def github_collect(pr, head, base, core_run, adm_run, documentor_run):
    # Refuse invalid identifiers before starting any subprocess.
    try:
        identifier(pr)
        require(sha(head) and sha(base) and head != base)
        require(len({identifier(x) for x in (core_run, adm_run, documentor_run)}) == 3)
        result = collect(transport(), pr, head, base, core_run, adm_run, documentor_run)
        # Only the explicit owner-local CLI entry point labels its own observation.
        # This is a statement about the local execution path, not signed evidence.
        result["kind"] = "owner-local-github-ci-observation"
        result["provider_metadata_observed"] = True
        return result
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        reject()
