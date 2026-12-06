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
        self.assertTrue(result["provider_metadata_observed"])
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
