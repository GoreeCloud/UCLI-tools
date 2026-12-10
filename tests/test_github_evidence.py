"""Synthetic provider metadata. No network or credentials in unit tests."""
import copy
import contextlib
import io
import json
import unittest
from unittest.mock import patch

from ucli import github_evidence as g
from ucli.cli import main

HEAD = "a" * 40
BASE = "b" * 40
BRANCH = "engineering/fixture"
ARGS = ("12", HEAD, BASE, "101", "102", "103")

def fixture():
    repo = {"id": g.REPO_ID}
    binding = {"number": 12, "head": {"sha": HEAD, "ref": BRANCH, "repo": repo},
               "base": {"sha": BASE, "ref": "main", "repo": repo}}
    routes = {
        "/pulls/12": dict(binding, state="open"),
        "/git/ref/heads/main": {"ref":"refs/heads/main", "object":{"type":"commit","sha":BASE}},
        "/branches/main/protection":{"enforce_admins":{"enabled":True},"required_status_checks":{
            "strict":True,"contexts":sorted(g.REQUIRED),
            "checks":[{"context":name,"app_id":15368} for name in sorted(g.REQUIRED)]}}
    }
    jid = 200
    for rid, (wid, path, names) in zip((101,102,103),g.WORKFLOWS):
        route = f"/actions/runs/{rid}"
        routes[route] = {"id":rid,"workflow_id":wid,"path":path,"event":"pull_request","repository":repo,
            "head_repository":repo,"head_sha":HEAD,"head_branch":BRANCH,"status":"completed","conclusion":"success",
            "pull_requests":[binding],"run_attempt":1}
        jobs=[]
        for name, required in names.items():
            jid += 1
            jobs.append({"id":jid,"run_id":rid,"run_attempt":1,"head_sha":HEAD,"name":name,"status":"completed",
                         "conclusion":"success","steps":[{"name":n,"status":"completed","conclusion":"success"} for n in required]})
        routes[route+"/attempts/1/jobs?per_page=100"]={"jobs":jobs,"total_count":len(jobs)}
    return routes

class CollectorTests(unittest.TestCase):
    def collect(self, routes):
        return g.collect(lambda key:copy.deepcopy(routes[key]), *ARGS)

    def test_success_and_no_release(self):
        result=self.collect(fixture())
        self.assertEqual(result["required_checks_successful"],6)
        self.assertFalse(result["provider_metadata_observed"])
        self.assertEqual(result["kind"], "ci-metadata-structural-validation")
        self.assertFalse(result["release_authorized"])
        self.assertFalse(result["cryptographically_attested"])
        self.assertEqual(set(result["record"]),{"schema_version","source_sha","checks"})

    def test_refusals(self):
        run="/actions/runs/101"
        jobs=run+"/attempts/1/jobs?per_page=100"
        cases=[
            ("/pulls/12",lambda x:x["head"].update(sha=BASE)),
            ("/pulls/12",lambda x:x["head"]["repo"].update(id=999)),
            ("/git/ref/heads/main",lambda x:x["object"].update(sha=HEAD)),
            ("/branches/main/protection",lambda x:x["required_status_checks"].update(strict=False)),
            ("/branches/main/protection",lambda x:x["required_status_checks"]["checks"][0].update(app_id=0)),
            ("/branches/main/protection",lambda x:x["required_status_checks"]["contexts"].pop()),
            (run,lambda x:x.update(workflow_id=999)),
            (run,lambda x:x.update(path="wrong.yml")),
            (run,lambda x:x.update(pull_requests=[])),
            (run,lambda x:x["pull_requests"][0].update(number=13)),
            (run,lambda x:x.update(conclusion="failure")),
            (jobs,lambda x:x.update(total_count=1000)),
            (jobs,lambda x:x["jobs"][0].update(run_attempt=2)),
            (jobs,lambda x:x["jobs"][0].update(conclusion="skipped")),
            (jobs,lambda x:x["jobs"][0]["steps"][0].update(conclusion="skipped")),
            (jobs,lambda x:x["jobs"][1].update(id=x["jobs"][0]["id"])),
            (jobs,lambda x:x["jobs"][1].update(name=x["jobs"][0]["name"])),
            (jobs,lambda x:x["jobs"][0].update(name="ADM Linux amd64")),
        ]
        for route, change in cases:
            with self.subTest(route=route,change=str(change)):
                r=fixture();change(r[route])
                with self.assertRaisesRegex(ValueError,"CI observation refused"):self.collect(r)

    def test_policy_changes_and_retry(self):
        for route,mutate in [
            ("/branches/main/protection",lambda x:x["enforce_admins"].update(enabled=False)),
            ("/actions/runs/101",lambda x:x.update(run_attempt=2)),
        ]:
            r=fixture();count=0
            def get(key):
                nonlocal count
                result=copy.deepcopy(r[key])
                if key==route:
                    count+=1
                    if count==2:mutate(result)
                return result
            with self.assertRaises(ValueError):g.collect(get,*ARGS)

    def test_unavailable(self):
        with self.assertRaisesRegex(ValueError,"CI observation refused"):
            g.collect(lambda _: (_ for _ in ()).throw(OSError("private detail")), *ARGS)

    def test_bad_input_no_process(self):
        for args in [("../secret",*ARGS[1:]),(ARGS[0],"bad",*ARGS[2:]),(*ARGS[:4],"101",ARGS[-1])]:
            with patch.object(g,"transport",side_effect=AssertionError("must not start")):
                with self.assertRaises(ValueError):g.github_collect(*args)

    def test_parser_and_redacted_error(self):
        out,err=io.StringIO(),io.StringIO()
        with patch.object(g,"transport",return_value=lambda _: (_ for _ in ()).throw(OSError("private detail"))):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(main(["engineering","collect-ci",*ARGS]),1)
        self.assertEqual(out.getvalue(),"")
        self.assertNotIn("private detail",err.getvalue())

    def test_json_bounds_and_duplicates(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'[]', b'x'*(g.MAX_RESPONSE+1)):
            with self.assertRaises(ValueError):g.read_json(raw)


    def test_final_sweep_refuses_earlier_run_changed_late(self):
        for mutate in (
            lambda x: x.update(run_attempt=2),
            lambda x: x.update(status="in_progress", conclusion=None),
            lambda x: x.update(conclusion="failure"),
            lambda x: x.update(head_sha=BASE),
        ):
            with self.subTest(mutate=mutate):
                routes = fixture()
                counts = {}
                seen = []
                def get(key):
                    seen.append(key)
                    counts[key] = counts.get(key, 0) + 1
                    result = copy.deepcopy(routes[key])
                    if key == "/actions/runs/101" and counts[key] == 3:
                        # Both other workflows have already been collected.
                        self.assertIn("/actions/runs/103/attempts/1/jobs?per_page=100", seen)
                        mutate(result)
                    return result
                with self.assertRaisesRegex(ValueError, "CI observation refused"):
                    g.collect(get, *ARGS)
                self.assertEqual(counts["/actions/runs/101"], 3)

    def test_final_sweep_stable_attempts_then_policy(self):
        routes = fixture()
        calls = []
        def get(key):
            calls.append(key)
            return copy.deepcopy(routes[key])
        result = g.collect(get, *ARGS)
        self.assertEqual(result["required_checks_successful"], 6)
        self.assertEqual(calls[-6:], [
            "/actions/runs/101", "/actions/runs/102", "/actions/runs/103",
            "/pulls/12", "/git/ref/heads/main", "/branches/main/protection",
        ])
        self.assertEqual([x["attempt"] for x in result["runs"]], [1, 1, 1])
        self.assertFalse(result["release_authorized"])

    def test_final_sweep_unavailable_fails_closed(self):
        routes = fixture()
        count = 0
        def get(key):
            nonlocal count
            if key == "/actions/runs/102":
                count += 1
                if count == 3:
                    raise TimeoutError("synthetic private transport detail")
            return copy.deepcopy(routes[key])
        with self.assertRaisesRegex(ValueError, "^CI observation refused: unavailable, changed, incomplete or invalid evidence$"):
            g.collect(get, *ARGS)
        self.assertEqual(count, 3)


    def test_fixture_verifier_never_claims_provider_origin(self):
        routes = fixture()
        with patch.object(g, "transport", side_effect=AssertionError("no provider access")):
            result = self.collect(routes)
        self.assertEqual(result["kind"], "ci-metadata-structural-validation")
        self.assertFalse(result["provider_metadata_observed"])
        self.assertFalse(result["cryptographically_attested"])
        self.assertFalse(result["release_authorized"])
        self.assertEqual(result["required_checks_successful"], 6)

    def test_owner_local_wrapper_marks_only_its_own_successful_path(self):
        # Simulates the fixed transport; does not constitute a live observation.
        routes = fixture()
        with patch.object(g, "transport", return_value=lambda key: copy.deepcopy(routes[key])) as transport:
            result = g.github_collect(*ARGS)
        transport.assert_called_once_with()
        self.assertEqual(result["kind"], "owner-local-github-ci-observation")
        self.assertTrue(result["provider_metadata_observed"])
        self.assertFalse(result["cryptographically_attested"])
        self.assertFalse(result["release_authorized"])
        self.assertEqual(result["record"], self.collect(routes)["record"])



# Real local pipe/process boundary; the fixed gh launch is replaced only in
# these tests by a disposable Python child emitting synthetic bytes.
import os
import subprocess
import sys

@unittest.skipUnless(sys.platform.startswith("linux"), "Linux-only owner-local transport")
class TransportTests(unittest.TestCase):
    def exercise(self, code, maximum=64, seconds=3, overall=10, expected=None):
        original = subprocess.Popen
        children = []
        def child(args, **kwargs):
            self.assertEqual(args, ["/usr/bin/gh", "api", "--hostname", "github.com",
                                    "--method", "GET", g.PREFIX + "/pulls/12"])
            self.assertEqual(kwargs["cwd"], "/")
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stdout"], subprocess.PIPE)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertEqual(set(kwargs["env"]), {"HOME", "PATH", "LANG", "GH_PROMPT_DISABLED",
                "GH_NO_UPDATE_NOTIFIER", "GH_NO_EXTENSION_UPDATE_NOTIFIER", "GH_PAGER", "GIT_TERMINAL_PROMPT"})
            p = original([sys.executable, "-I", "-B", "-c", code],
                         cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            children.append(p)
            return p
        try:
            with patch.object(g, "trusted_gh", return_value="/usr/bin/gh"), \
                 patch.object(g, "MAX_RESPONSE", maximum), \
                 patch.object(g, "REQUEST_SECONDS", seconds), \
                 patch.object(g, "OVERALL_SECONDS", overall), \
                 patch.object(g.subprocess, "Popen", side_effect=child):
                get = g.transport()
                if expected is None:
                    with self.assertRaises((ValueError, subprocess.SubprocessError)):
                        get("/pulls/12")
                else:
                    self.assertEqual(get("/pulls/12"), expected)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())
            self.assertTrue(children[0].stdout.closed)
        finally:
            for p in children:
                if p.poll() is None:
                    p.kill()
                    p.wait()
                if p.stdout and not p.stdout.closed:
                    p.stdout.close()

    def test_stream_exact_limit_and_one_byte_over(self):
        self.exercise("import sys;sys.stdout.buffer.write(b'{}'+b' '*62)", expected={})
        self.exercise("import sys;sys.stdout.buffer.write(b'{}'+b' '*63)")
        self.exercise("import sys;sys.stdout.buffer.write(b'{}'+b' '*65536)")

    def test_stream_malformed_or_unsuccessful_exit(self):
        for code in (
            "import sys;sys.stdout.buffer.write(b'\\xff')",
            "print('{\"a\":1,\"a\":2}')",
            "print('{}');raise SystemExit(3)",
            "print('not-json')",
        ):
            with self.subTest(code=code):
                self.exercise(code)

    def test_silent_child_and_open_pipe_timeout(self):
        self.exercise("import time;time.sleep(20)", seconds=0.5)
        self.exercise("import time;print('{}',flush=True);time.sleep(20)", seconds=0.5)

    def test_early_eof_but_process_still_running(self):
        self.exercise("import os,time;os.close(1);time.sleep(20)", seconds=0.5)

    def test_overall_budget_caps_per_request(self):
        self.exercise("import time;time.sleep(20)", seconds=3, overall=0.5)
        with patch.object(g, "trusted_gh", return_value="/usr/bin/gh"), \
             patch.object(g, "OVERALL_SECONDS", 0), \
             patch.object(g.subprocess, "Popen", side_effect=AssertionError("expired budget must not launch")):
            with self.assertRaisesRegex(ValueError, "CI observation refused"):
                g.transport()("/pulls/12")

    def test_process_launch_failure_sanitized_at_cli(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(g, "trusted_gh", return_value="/usr/bin/gh"), \
             patch.object(g.subprocess, "Popen", side_effect=OSError("synthetic private detail")), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["engineering", "collect-ci", *ARGS]), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("synthetic private detail", err.getvalue())
        self.assertIn("CI observation refused", err.getvalue())
