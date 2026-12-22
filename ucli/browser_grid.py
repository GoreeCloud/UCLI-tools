"""BrowserLab Grid: bounded, deterministic, owner-local render scheduling.

No daemon, remote worker, network transport, persistent queue or host-wide lock.
Every scheduled job reuses AgentRunner's admitted guarded-render execution.
"""
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time

from . import agent_runner as agent, browser_system, sandbox_lab as lab, sandbox_workspace as workspace

MAX_JOBS = 3
MAX_LAUNCHES = MAX_JOBS * agent.MAX_BROWSER_LAUNCHES
MAX_BYTES = 384 * 1024
MAX_SECONDS = 120
JOB_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}\Z")


def _identifier(value):
    return isinstance(value, str) and JOB_ID.fullmatch(value) is not None


def _order(jobs):
    """Dependency-first, then highest priority, then original manifest order."""
    pending = list(jobs)
    done = set()
    ordered = []
    while pending:
        ready = [j for j in pending if set(j["depends_on"]) <= done]
        if not ready:
            raise ValueError("dependency cycle or unknown dependency")
        job = max(ready, key=lambda j: j["priority"])
        pending.remove(job)
        ordered.append(job)
        done.add(job["id"])
    return ordered


def _load(root, path, pin):
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    directory, identity = workspace._root(root)
    model = agent._json(path, pin)
    if (not isinstance(model, dict) or set(model) != {"schema_version", "browser_sha256", "jobs"}
            or type(model["schema_version"]) is not int or model["schema_version"] != 1
            or not agent._pin(model["browser_sha256"])
            or not isinstance(model["jobs"], list) or not 1 <= len(model["jobs"]) <= MAX_JOBS):
        raise ValueError("invalid grid manifest")
    ids = set()
    for job in model["jobs"]:
        if (not isinstance(job, dict)
                or set(job) != {"id", "priority", "depends_on", "html", "html_sha256", "result_sha256"}
                or not _identifier(job["id"]) or job["id"] in ids
                or type(job["priority"]) is not int or not 0 <= job["priority"] <= 9
                or not isinstance(job["depends_on"], list) or len(job["depends_on"]) >= MAX_JOBS
                or any(not _identifier(dep) for dep in job["depends_on"])
                or len(set(job["depends_on"])) != len(job["depends_on"])
                or job["id"] in job["depends_on"]
                or not isinstance(job["html"], str) or not agent.HTML_NAME.fullmatch(job["html"])
                or not agent._pin(job["html_sha256"]) or not agent._pin(job["result_sha256"])):
            raise ValueError("invalid grid job")
        ids.add(job["id"])
    ordered = _order(model["jobs"])
    prepared = []
    total = 0
    for job in ordered:
        data = lab._private_bytes(directory / job["html"], job["html_sha256"])
        total += len(data)
        if total > MAX_BYTES:
            raise ValueError("grid input budget")
        prepared.append((job["id"], (agent.BROWSER_CAPABILITY, job["result_sha256"],
                                     (data, model["browser_sha256"]))))
    if lab._identity(directory.lstat()) != lab._identity(identity) or directory.resolve(strict=True) != directory:
        raise ValueError("grid input directory changed")
    return model["browser_sha256"], prepared, total


def _admission(path, pin, manifest_pin, browser_pin, count):
    model = agent._json(path, pin)
    if (not isinstance(model, dict)
            or set(model) != {"schema_version", "manifest_sha256", "browser_sha256",
                              "max_jobs", "max_launches", "max_concurrency", "execution_seconds"}
            or type(model["schema_version"]) is not int or model["schema_version"] != 1
            or model["manifest_sha256"] != manifest_pin or model["browser_sha256"] != browser_pin
            or type(model["max_jobs"]) is not int or not count <= model["max_jobs"] <= MAX_JOBS
            or type(model["max_launches"]) is not int
            or not count * agent.MAX_BROWSER_LAUNCHES <= model["max_launches"] <= MAX_LAUNCHES
            or type(model["max_concurrency"]) is not int or model["max_concurrency"] != 1
            or type(model["execution_seconds"]) is not int or not 1 <= model["execution_seconds"] <= MAX_SECONDS):
        raise ValueError("grid admission mismatch")
    return model["execution_seconds"]


def _receipt(kind, status, **fields):
    return lab.receipt(kind, status, resource_profile="browserguard-v2",
                       remote_dispatch_allowed=False, persistent_queue=False,
                       host_wide_concurrency_enforced=False, max_concurrency_per_invocation=1,
                       admission_signature_verified=False, identity_verified=False, **fields)


def inventory():
    return _receipt("headless-grid-inventory", "complete",
                    capability=agent.BROWSER_CAPABILITY, max_jobs=MAX_JOBS,
                    max_launches=MAX_LAUNCHES, max_input_bytes=MAX_BYTES,
                    max_execution_seconds=MAX_SECONDS, scheduling="dependency-priority-stable")


def preview(root, manifest, manifest_sha256):
    kind = "headless-grid-preview"
    try:
        _, jobs, total = _load(root, manifest, manifest_sha256)
        return _receipt(kind, "complete", manifest_sha256=manifest_sha256,
                        ordered_job_ids=[job[0] for job in jobs], jobs=len(jobs),
                        launches=len(jobs)*agent.MAX_BROWSER_LAUNCHES, input_bytes=total,
                        executed=False)
    except (OSError, ValueError, RecursionError):
        return _receipt(kind, "unavailable-or-refused", executed=False)


def run(root, manifest, manifest_sha256, admission, admission_sha256):
    kind = "headless-grid-run"
    completed = 0
    try:
        browser_pin, jobs, total = _load(root, manifest, manifest_sha256)
        budget = _admission(admission, admission_sha256, manifest_sha256, browser_pin, len(jobs))
        browser_system._verify(browser_pin)
        deadline = time.monotonic() + budget
        evidence = []
        for job_id, job in jobs:
            if time.monotonic() >= deadline:
                return _receipt(kind, "timeout", jobs_completed=completed, failed_job_id=job_id)
            status, raw = agent._execute(job, deadline)
            if status != "complete":
                return _receipt(kind, status, jobs_completed=completed, failed_job_id=job_id)
            if time.monotonic() >= deadline:
                return _receipt(kind, "timeout", jobs_completed=completed, failed_job_id=job_id)
            observed = hashlib.sha256(raw).hexdigest()
            if not hmac.compare_digest(observed, job[1]):
                return _receipt(kind, "result-mismatch", jobs_completed=completed, failed_job_id=job_id)
            evidence.append({"id":job_id, "result_sha256":observed, "result_bytes":len(raw)})
            completed += 1
        witness = {"schema_version":1, "manifest_sha256":manifest_sha256,
                   "admission_sha256":admission_sha256, "browser_sha256":browser_pin,
                   "resource_profile":"browserguard-v2", "jobs":evidence}
        encoded = json.dumps(witness, sort_keys=True, separators=(",", ":")).encode("ascii")
        return _receipt(kind, "complete", jobs_completed=completed, input_bytes=total,
                        launches=completed*agent.MAX_BROWSER_LAUNCHES, execution_seconds=budget,
                        witness=witness, witness_sha256=hashlib.sha256(b"ucli-grid-witness-v1\0"+encoded).hexdigest())
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused", jobs_completed=completed)
