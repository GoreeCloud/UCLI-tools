"""Bounded inspection and assertion workflows over guarded rendered HTML.

No arbitrary selectors, scripts, URLs, navigation, persistent session or host
writes. Inspector reports structural counts; automation tests a single DOM
snapshot, not a live interaction or accessibility certification.
"""
import hashlib
from html.parser import HTMLParser
import json
import os
import re
import subprocess
import sys

from . import browser_guard as guard, sandbox_lab as lab

MAX_NODES = 20000
MAX_IDS = 2048
MAX_STEPS = 16
ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
TAGS = frozenset(("a", "button", "form", "img", "input", "select", "textarea",
                  "h1", "h2", "h3", "h4", "h5", "h6", "main", "nav", "title"))


class Snapshot(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.nodes = 0
        self.ids = {}
        self.counts = {tag: 0 for tag in sorted(TAGS)}
        self.images_without_alt = 0

    def handle_starttag(self, tag, attrs):
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise ValueError("DOM element budget")
        if tag in self.counts:
            self.counts[tag] += 1
        attributes = dict(attrs)
        if tag == "img" and "alt" not in attributes:
            self.images_without_alt += 1
        value = attributes.get("id")
        if value is not None and ID.fullmatch(value):
            if value not in self.ids and len(self.ids) >= MAX_IDS:
                raise ValueError("DOM ID budget")
            self.ids[value] = self.ids.get(value, 0) + 1


def _snapshot(raw):
    if not 0 < len(raw) < 4 * 1024 * 1024:
        raise ValueError("DOM byte budget")
    parser = Snapshot()
    parser.feed(raw.decode("utf-8"))
    parser.close()
    if not parser.nodes:
        raise ValueError("empty DOM")
    return parser


def _observation(path, expected_sha256, browser_sha256):
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    data = lab._private_bytes(path, expected_sha256)
    admission = guard.fixture(browser_sha256)
    if not admission["ok"]:
        return admission["status"], None, None
    status, raw = guard._run(data, browser_sha256)
    if status != "complete":
        return status, None, None
    return status, _snapshot(raw), hashlib.sha256(raw).hexdigest()


def _receipt(kind, status, **fields):
    return guard._receipt(kind, status, live_interaction_supported=False,
                          accessibility_certified=False, **fields)


def inspect(path, expected_sha256, browser_sha256):
    kind = "headless-guarded-dom-inspection"
    try:
        status, snapshot, digest = _observation(path, expected_sha256, browser_sha256)
        if status != "complete":
            return _receipt(kind, status)
        return _receipt(kind, "complete", input_sha256=expected_sha256,
                        dom_sha256=digest, element_count=snapshot.nodes,
                        tag_counts=snapshot.counts,
                        duplicate_supported_ids=sum(count > 1 for count in snapshot.ids.values()),
                        images_without_alt_attribute=snapshot.images_without_alt)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate plan field")
        result[key] = value
    return result


def _plan(path, expected):
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    plan = json.loads(lab._private_bytes(path, expected), object_pairs_hook=_pairs)
    if (not isinstance(plan, dict) or set(plan) != {"schema_version", "steps"}
            or type(plan["schema_version"]) is not int or plan["schema_version"] != 1
            or not isinstance(plan["steps"], list) or not 1 <= len(plan["steps"]) <= MAX_STEPS):
        raise ValueError("invalid automation plan")
    for step in plan["steps"]:
        if not isinstance(step, dict) or set(step) != {"operation", "target", "expected_count"}:
            raise ValueError("invalid step")
        operation, target, count = step["operation"], step["target"], step["expected_count"]
        if (not isinstance(target, str) or type(count) is not int or not 0 <= count <= MAX_NODES
                or not ((operation == "assert-tag-count" and target in TAGS)
                        or (operation == "assert-id-count" and ID.fullmatch(target)))):
            raise ValueError("unsupported assertion")
    return plan["steps"]


def automate(path, expected_sha256, browser_sha256, plan_path, plan_sha256):
    kind = "headless-guarded-assertion-workflow"
    try:
        steps = _plan(plan_path, plan_sha256)
        status, snapshot, digest = _observation(path, expected_sha256, browser_sha256)
        if status != "complete":
            return _receipt(kind, status, steps_completed=0)
        for index, step in enumerate(steps, 1):
            counts = snapshot.counts if step["operation"] == "assert-tag-count" else snapshot.ids
            if counts.get(step["target"], 0) != step["expected_count"]:
                return _receipt(kind, "assertion-failed", steps_completed=index - 1,
                                failed_step=index)
        return _receipt(kind, "complete", input_sha256=expected_sha256,
                        plan_sha256=plan_sha256, dom_sha256=digest,
                        steps_completed=len(steps))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")
