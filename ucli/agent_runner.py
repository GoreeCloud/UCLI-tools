"""AgentRunner: owner-local reviewed, explicitly admitted fixed capability plans.

No generic registry dispatch, AI model invocation, shell, host writes or remote grants.
The admission file is digest-pinned review evidence, not a signed identity credential.
"""
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time

from . import sandbox_lab as lab, resource_guard as guard, sandbox_workspace as workspace, browser_guard as browser, browser_system

CLI_CAPABILITIES = frozenset(("ucli.sandbox.guarded-run", "ucli.sandbox.workspace-run"))
BROWSER_CAPABILITY = "ucli.browser.guarded-render"
CAPABILITIES = CLI_CAPABILITIES | {BROWSER_CAPABILITY}
HTML_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}\.html\Z")
MAX_BROWSER_LAUNCHES = 2
PLAN_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}\.json\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
MAX_JOBS = 4
MAX_LAUNCHES = 16
MAX_INPUT_BYTES = 512 * 1024
MAX_SECONDS = 60


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _pin(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def _json(path, pin):
    return json.loads(lab._private_bytes(path, pin), object_pairs_hook=lab._unique_pairs)


def _load(root, plan_path, plan_sha256):
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    directory, identity = workspace._root(root)
    model = _json(plan_path, plan_sha256)
    if (not isinstance(model, dict) or set(model) != {"schema_version", "jobs"}
            or type(model["schema_version"]) is not int or model["schema_version"] not in (1, 2)
            or not isinstance(model["jobs"], list) or not 1 <= len(model["jobs"]) <= MAX_JOBS):
        raise ValueError("invalid runner plan")
    prepared = []
    total, launches, browser_jobs = 0, 0, 0
    for job in model["jobs"]:
        if (not isinstance(job, dict) or set(job) != {"capability", "plan", "plan_sha256", "result_sha256"}
                or not isinstance(job["capability"], str) or job["capability"] not in (CLI_CAPABILITIES if model["schema_version"] == 1 else CAPABILITIES)
                or not isinstance(job["plan"], str) or not PLAN_NAME.fullmatch(job["plan"])
                or not _pin(job["plan_sha256"]) or not _pin(job["result_sha256"])):
            raise ValueError("unadmitted job")
        path = directory / job["plan"]
        if job["capability"] == "ucli.sandbox.guarded-run":
            data, stages = lab._load_plan(path, job["plan_sha256"])
            payload = (data, stages)
            total += len(data)
            launches += len(stages)
        elif job["capability"] == "ucli.sandbox.workspace-run":
            payload, size = workspace._load(directory, path, job["plan_sha256"])
            total += size
            launches += 1
        else:
            child = _json(path, job["plan_sha256"])
            if (not isinstance(child, dict) or set(child) != {"schema_version", "html", "html_sha256", "browser_sha256"}
                    or type(child["schema_version"]) is not int or child["schema_version"] != 1
                    or not isinstance(child["html"], str) or not HTML_NAME.fullmatch(child["html"])
                    or not _pin(child["html_sha256"]) or not _pin(child["browser_sha256"])):
                raise ValueError("invalid browser job")
            browser_jobs += 1
            if browser_jobs > 1:
                raise ValueError("browser job budget")
            data = lab._private_bytes(directory / child["html"], child["html_sha256"])
            payload = (data, child["browser_sha256"])
            total += len(data)
            launches += MAX_BROWSER_LAUNCHES
        if total > MAX_INPUT_BYTES or launches > MAX_LAUNCHES:
            raise ValueError("runner aggregate budget")
        prepared.append((job["capability"], job["result_sha256"], payload))
    if (model["schema_version"] == 2) != bool(browser_jobs):
        raise ValueError("plan version mismatch")
    if lab._identity(directory.lstat()) != lab._identity(identity) or directory.resolve(strict=True) != directory:
        raise ValueError("runner input directory changed")
    return prepared, total, launches


def _admission(path, pin, plan_sha256, prepared, launches):
    model = _json(path, pin)
    expected = sorted({job[0] for job in prepared})
    browser_jobs = [job for job in prepared if job[0] == BROWSER_CAPABILITY]
    keys = {"schema_version", "plan_sha256", "capabilities", "max_launches", "execution_seconds"}
    if browser_jobs:
        keys |= {"browser_sha256", "max_browser_launches"}
    if (not isinstance(model, dict)
            or set(model) != keys
            or type(model["schema_version"]) is not int or model["schema_version"] != (2 if browser_jobs else 1)
            or model["plan_sha256"] != plan_sha256
            or model["capabilities"] != expected
            or type(model["max_launches"]) is not int or not launches <= model["max_launches"] <= MAX_LAUNCHES
            or type(model["execution_seconds"]) is not int or not 1 <= model["execution_seconds"] <= MAX_SECONDS):
        raise ValueError("approval scope mismatch")
    if browser_jobs:
        if (model["browser_sha256"] != browser_jobs[0][2][1]
                or type(model["max_browser_launches"]) is not int
                or model["max_browser_launches"] != MAX_BROWSER_LAUNCHES):
            raise ValueError("browser admission mismatch")
    return model["execution_seconds"]


def _receipt(kind, status, **fields):
    return lab.receipt(kind, status, resource_profile="resourceguard-v1",
                       admission_signature_verified=False, identity_verified=False,
                       autonomous_execution=False, host_write_allowed=False, **fields)


def inventory():
    return _receipt("sandbox-agent-inventory", "complete", capabilities=sorted(CAPABILITIES),
                    max_jobs=MAX_JOBS, max_launches=MAX_LAUNCHES,
                    max_input_bytes=MAX_INPUT_BYTES, max_execution_seconds=MAX_SECONDS,
                    browser_resource_profile="browserguard-v2", max_browser_launches=MAX_BROWSER_LAUNCHES)


def preview(root, plan_path, plan_sha256):
    kind = "sandbox-agent-preview"
    try:
        jobs, total, launches = _load(root, plan_path, plan_sha256)
        return _receipt(kind, "complete", plan_sha256=plan_sha256,
                        capabilities=sorted({job[0] for job in jobs}), jobs=len(jobs),
                        input_bytes=total, launches=launches, executed=False,
                        browser_launches=MAX_BROWSER_LAUNCHES if any(j[0] == BROWSER_CAPABILITY for j in jobs) else 0)
    except (OSError, ValueError, RecursionError):
        return _receipt(kind, "unavailable-or-refused", executed=False)


def _remaining(deadline):
    return min(30, deadline-time.monotonic())


def _execute(job, deadline):
    capability, _, payload = job
    if capability == "ucli.sandbox.guarded-run":
        data, stages = payload
        for stage in stages:
            remaining = _remaining(deadline)
            if remaining <= 0:
                return "timeout", b""
            status, data = guard._run(data, stage=stage, timeout=remaining)
            if status != "complete":
                return status, b""
            if _remaining(deadline) <= 0:
                return "timeout", b""
        return "complete", data
    if capability == "ucli.sandbox.workspace-run":
        remaining = _remaining(deadline)
        if remaining <= 0:
            return "timeout", b""
        status, raw = workspace._execute(payload, timeout=remaining)
        if status != "complete":
            return status, b""
        if _remaining(deadline) <= 0:
            return "timeout", b""
        return status, raw
    if capability == BROWSER_CAPABILITY:
        data, pin = payload
        if _remaining(deadline) <= 0:
            return "timeout", b""
        status, raw = browser._run(lab.FIXTURE, pin, deadline=deadline)
        if status != "complete":
            return status, b""
        if b'<p id="result">ucli-render-verified</p>' not in raw:
            return "unexpected-result", b""
        if _remaining(deadline) <= 0:
            return "timeout", b""
        status, raw = browser._run(data, pin, deadline=deadline)
        if status != "complete":
            return status, b""
        if _remaining(deadline) <= 0:
            return "timeout", b""
        if not raw:
            return "unexpected-result", b""
        raw.decode("utf-8")
        return "complete", raw
    raise ValueError("unadmitted capability")


def run(root, plan_path, plan_sha256, admission_path, admission_sha256):
    kind = "sandbox-agent-run"
    completed = 0
    try:
        jobs, total, launches = _load(root, plan_path, plan_sha256)
        budget = _admission(admission_path, admission_sha256, plan_sha256, jobs, launches)
        browser_jobs = [job for job in jobs if job[0] == BROWSER_CAPABILITY]
        if browser_jobs:
            browser_system._verify(browser_jobs[0][2][1])
        deadline = time.monotonic() + budget
        evidence = []
        for index, job in enumerate(jobs, 1):
            if _remaining(deadline) <= 0:
                return _receipt(kind, "timeout", jobs_completed=completed, failed_job=index)
            status, raw = _execute(job, deadline)
            if status != "complete":
                return _receipt(kind, status, jobs_completed=completed, failed_job=index)
            if _remaining(deadline) <= 0:
                return _receipt(kind, "timeout", jobs_completed=completed, failed_job=index)
            observed = _digest(raw)
            if not hmac.compare_digest(observed, job[1]):
                return _receipt(kind, "result-mismatch", jobs_completed=completed, failed_job=index)
            evidence.append({"capability": job[0], "result_sha256": observed, "result_bytes": len(raw)})
            completed += 1
        witness = {"schema_version": 2 if browser_jobs else 1, "plan_sha256": plan_sha256,
                   "admission_sha256": admission_sha256, "jobs": evidence}
        if browser_jobs:
            witness["browser_sha256"] = browser_jobs[0][2][1]
            witness["browser_resource_profile"] = "browserguard-v2"
            witness["browser_launches"] = MAX_BROWSER_LAUNCHES
        canonical = json.dumps(witness, sort_keys=True, separators=(",", ":")).encode("ascii")
        return _receipt(kind, "complete", jobs_completed=completed, input_bytes=total,
                        launches=launches, execution_seconds=budget, witness=witness,
                        **({"browser_resource_profile": "browserguard-v2"} if browser_jobs else {}),
                        witness_sha256=_digest((b"ucli-agent-witness-v2\0" if browser_jobs else b"ucli-agent-witness-v1\0")+canonical))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused", jobs_completed=completed)
