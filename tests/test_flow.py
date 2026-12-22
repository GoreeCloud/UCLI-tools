import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import flow
from ucli.cli import main


class FlowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "private-workflow.json"

    def stage(self, name, deps=(), cap="ucli.capability.summary"):
        return {"id": name, "capability": cap, "depends_on": list(deps)}

    def put(self, stages):
        return self.raw(json.dumps({"schema_version":1,"stages":stages}).encode())

    def raw(self, raw):
        self.path.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_deterministic_dependency_waves(self):
        sha=self.put([self.stage("final",["left","right"]),self.stage("right",["start"]),self.stage("start"),self.stage("left",["start"])])
        r=flow.review(self.path,sha.upper())
        self.assertEqual(r["dependency_waves"],[["start"],["left","right"],["final"]])
        self.assertEqual(r["dependency_count"],4)
        self.assertEqual(r["stage_count"],4)
        self.assertEqual(r["stages_executed"],0)
        self.assertFalse(r["execution_supported"])
        self.assertFalse(r["execution_authorized"])
        self.assertEqual(r,flow.review(self.path,sha))
        self.assertNotIn(str(self.path),json.dumps(r))

    def test_bad_graphs(self):
        for stages in ([self.stage("a",["b"]),self.stage("b",["a"])],
                       [self.stage("a",["b"])],[self.stage("a",["a"])],
                       [self.stage("a"),self.stage("a")],
                       [self.stage("a"),self.stage("b",["a","a"])],[]):
            with self.assertRaises(ValueError):
                flow.review(self.path,self.put(stages))

    def test_denies_unreviewed_capabilities_and_arguments(self):
        for cap in ("ucli.file.copy","ucli.system.doctor","ucli.adm.status","ucli.capability.show","ucli.workflow.review","private-marker"):
            with self.assertRaisesRegex(ValueError,"not admitted"):
                flow.review(self.path,self.put([self.stage("a",cap=cap)]))
        for extra in ({"args":[]},{"command":"shell"},{"apply":True},{"retry":1}):
            with self.assertRaisesRegex(ValueError,"stage fields"):
                flow.review(self.path,self.put([dict(self.stage("a"),**extra)]))

    def test_schema_duplicate_and_bad_digest(self):
        for raw in (b'{"schema_version":1,"schema_version":1,"stages":[]}',b'{"schema_version":true,"stages":[]}',b'{"schema_version":NaN,"stages":[]}',b"\xff"):
            with self.assertRaises(ValueError):
                flow.review(self.path,self.raw(raw))
        sha=self.put([self.stage("a")])
        self.assertNotEqual(sha,"0"*64)
        with self.assertRaisesRegex(ValueError,"digest mismatch"):
            flow.review(self.path,"0"*64)
        with patch("ucli.flow.regular",side_effect=AssertionError("read")):
            with self.assertRaises(ValueError):flow.review(self.path,"invalid")

    def test_bounds(self):
        for stages in ([self.stage("s"+str(i)) for i in range(65)], [self.stage("a",["s"+str(i) for i in range(9)])]):
            with self.assertRaises(ValueError):flow.review(self.path,self.put(stages))
        with self.assertRaises(ValueError):flow.review(self.path,self.raw(b" "*65537))

    def test_reparse_and_symlink_denial(self):
        from types import SimpleNamespace
        sha=self.put([self.stage("a")])
        with patch("ucli.flow.regular",return_value=(self.path,SimpleNamespace(st_size=4,st_file_attributes=0x400))),patch("ucli.flow.open_regular",side_effect=AssertionError("read")):
            with self.assertRaises(ValueError):flow.review(self.path,sha)
        link=self.path.parent/"link"
        try:link.symlink_to(self.path)
        except (OSError,NotImplementedError):return
        with self.assertRaises(ValueError):flow.review(link,sha)

    def test_cli_inert_and_error_redaction(self):
        sha=self.put([self.stage("a")])
        out,err=io.StringIO(),io.StringIO()
        with patch("ucli.cli.dispatch",side_effect=AssertionError("dispatch")),patch("ucli.registry.summary",side_effect=AssertionError("stage")),patch("subprocess.run",side_effect=AssertionError("process")),patch("socket.socket",side_effect=AssertionError("network")),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            self.assertEqual(main(["workflow","review",str(self.path),sha]),0)
        self.assertEqual(json.loads(out.getvalue())["stages_executed"],0)
        sha=self.put([self.stage("a",cap="private-marker")])
        out,err=io.StringIO(),io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            self.assertEqual(main(["workflow","review",str(self.path),sha]),1)
        self.assertEqual(out.getvalue(),"")
        self.assertNotIn("private-marker",err.getvalue())
