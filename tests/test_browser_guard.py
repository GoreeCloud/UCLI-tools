import hashlib
import os
from pathlib import Path
import stat
import sys
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

from ucli import browser_guard as bg, browser_system, resource_guard as guard, registry, sandbox_lab as lab


def sha(data):
    return hashlib.sha256(data).hexdigest()


def chunk(tag, payload):
    return struct.pack(">I",len(payload))+tag+payload+struct.pack(">I",zlib.crc32(tag+payload))


def synthetic_png():
    header = struct.pack(">IIBBBBB",1280,720,8,2,0,0,0)
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",header)+chunk(b"IDAT",b"synthetic")+chunk(b"IEND",b"")


class ContractTests(unittest.TestCase):
    def test_distinct_fixed_resource_profile(self):
        unit = "ucli-resource-"+"a"*32+".service"
        cmd = guard._command(unit,["bwrap"],profile="browserguard-v2")
        for value in ("MemoryMax=1024M","MemorySwapMax=0","TasksMax=256","CPUQuota=200%","RuntimeMaxSec=30s","KillMode=control-group","NoNewPrivileges=yes","LimitFSIZE=4194304"):
            self.assertIn("--property="+value,cmd)
        self.assertIn("browserguard-v2",cmd)
        self.assertNotIn("--property=MemoryMax=128M",cmd)
        with self.assertRaises(ValueError):
            guard._command(unit,["bwrap"],profile="unrestricted")

    def test_guarded_fixture_no_fallback(self):
        for status, raw in (("engine-failed",b"secret"),("complete",b"wrong"),("cleanup-unconfirmed",b"")):
            with patch.object(bg,"_run",return_value=(status,raw)):
                receipt=bg.fixture("a"*64)
            self.assertFalse(receipt["ok"])
            self.assertFalse(receipt["resource_admission_verified"])
        with patch.object(bg,"_run",return_value=("complete",b'<p id="result">ucli-render-verified</p>')):
            self.assertTrue(bg.fixture("a"*64)["resource_admission_verified"])

    def test_capture_format_limits(self):
        png=synthetic_png()
        self.assertEqual(bg._validate(png,"png"),{"width":1280,"height":720})
        for raw in (png[:-1],png+b"extra",png[:30]+bytes([png[30]^1])+png[31:],b"x"):
            with self.assertRaises(ValueError):
                bg._validate(raw,"png")
        self.assertEqual(bg._validate(b"%PDF-1.7\n%%EOF\n","pdf"),{})
        for raw in (b"bad",b"%PDF-1.7\n",b"%PDF-1.7\n%%EOF\ntrailing",b"x"*guard.BROWSER_OUTPUT):
            with self.assertRaises(ValueError):
                bg._validate(raw,"pdf")

    def test_guarded_backend_pin_before_and_after(self):
        with patch.object(browser_system,"_verify") as verify, patch.object(lab,"_base",return_value=["bwrap"]) as base, patch.object(guard,"_run_isolated",return_value=("complete",b"data")) as run:
            self.assertEqual(bg._run(b"fixture","a"*64,"png"),("complete",b"data"))
        self.assertEqual(verify.call_count,2)
        base.assert_called_once_with(browser=True)
        args,data=run.call_args.args
        self.assertIn(bg.CAPTURE,args)
        self.assertIn("--file",args)
        self.assertNotIn("--no-sandbox",args)
        self.assertEqual(data,b"fixture")
        self.assertEqual(run.call_args.kwargs,{"timeout":40,"profile":"browserguard-v2"})
        with patch.object(browser_system,"_verify",side_effect=[None,ValueError("drift")]), patch.object(lab,"_base",return_value=["bwrap"]), patch.object(guard,"_run_isolated",return_value=("complete",b"data")):
            with self.assertRaises(ValueError):
                bg._run(b"fixture","a"*64,"pdf")

    def test_registry_no_remote(self):
        for name in ("guarded-fixture","guarded-render","capture-png","capture-pdf"):
            entry=registry.describe("ucli.browser."+name)["capabilities"][0]
            self.assertFalse(entry["remote_execution_allowed"])
            self.assertEqual(entry["mesh"]["state"],"required-unqualified")


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Unix fixture")
class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.html=self.root/"page.html"
        self.html.write_bytes(b"<p>reviewed</p>")
        self.html.chmod(0o600)
        self.pin=sha(self.html.read_bytes())

    def test_exclusive_artifact(self):
        dest=self.root/"out.png"
        raw=synthetic_png()
        with patch.object(bg,"fixture",return_value={"ok":True}), patch.object(bg,"_run",return_value=("complete",raw)):
            result=bg.png(str(self.html),self.pin,"a"*64,str(dest))
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["artifact_sha256"],sha(raw))
        self.assertEqual(dest.read_bytes(),raw)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode),0o600)
        self.assertEqual(dest.stat().st_nlink,1)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),["out.png","page.html"])
        with patch.object(bg,"fixture",side_effect=AssertionError("must not execute")):
            self.assertFalse(bg.png(str(self.html),self.pin,"a"*64,str(dest))["ok"])
        self.assertEqual(dest.read_bytes(),raw)

    def test_invalid_or_failed_capture_no_file(self):
        for status,raw in (("complete",b"bad"),("cleanup-unconfirmed",b"partial")):
            dest=self.root/"out.pdf"
            with patch.object(bg,"fixture",return_value={"ok":True}), patch.object(bg,"_run",return_value=(status,raw)):
                self.assertFalse(bg.pdf(str(self.html),self.pin,"a"*64,str(dest))["ok"])
            self.assertFalse(dest.exists())

    def test_destination_conflict_no_overwrite(self):
        dest=self.root/"out.pdf"
        fd,name=bg._destination(str(dest),"pdf")
        try:
            dest.write_bytes(b"prior")
            self.assertEqual(bg._publish(fd,name,b"new"),"destination-refused")
        finally:
            os.close(fd)
        self.assertEqual(dest.read_bytes(),b"prior")
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),["out.pdf","page.html"])

    def test_failed_staging_cleanup_reported_and_original_preserved(self):
        dest=self.root/"out.pdf"
        fd,name=bg._destination(str(dest),"pdf")
        try:
            dest.write_bytes(b"prior")
            with patch.object(bg.os,"unlink",side_effect=PermissionError("simulated stage removal failure")):
                self.assertEqual(bg._publish(fd,name,b"new"),"stage-cleanup-unconfirmed")
        finally:
            os.close(fd)
        self.assertEqual(dest.read_bytes(),b"prior")
        stages=list(self.root.glob(".ucli-capture-*"))
        self.assertEqual(len(stages),1)
        self.assertEqual(stages[0].read_bytes(),b"new")

    def test_post_link_uncertainty_preserves_final(self):
        dest=self.root/"out.pdf"
        fd,name=bg._destination(str(dest),"pdf")
        try:
            with patch.object(bg.os,"unlink",side_effect=PermissionError("simulated stage removal failure")):
                self.assertEqual(bg._publish(fd,name,b"new"),"publication-unconfirmed")
        finally:
            os.close(fd)
        self.assertEqual(dest.read_bytes(),b"new")
        self.assertEqual(len(list(self.root.glob(".ucli-capture-*"))),1)

    def test_destination_symlink_and_wrong_mode(self):
        link=self.root/"alias"
        link.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(ValueError):
            bg._destination(str(link/"out.png"),"png")
        self.root.chmod(0o755)
        try:
            with self.assertRaises(ValueError):
                bg._destination(str(self.root/"out.png"),"png")
        finally:
            self.root.chmod(0o700)

    def test_actual_guarded_capture(self):
        if os.environ.get("UCLI_BROWSER_GUARD_RUNTIME_TESTS")!="1":
            self.skipTest("opt-in compatible system Chromium and cgroup host")
        inv=browser_system.inventory()
        self.assertTrue(inv["ok"],inv)
        pin=inv["runtime_sha256"]
        result=bg.fixture(pin)
        self.assertTrue(result["ok"],result)
        data=b'<html><body><h1 id="marker">pending</h1><script>document.getElementById("marker").textContent="UCLI verified capture";</script></body></html>'
        self.html.write_bytes(data)
        digest=sha(data)
        dom=bg.render(str(self.html),digest,pin)
        self.assertTrue(dom["ok"],dom)
        self.assertIn("UCLI verified capture",dom["dom"])
        for mode,fn in (("png",bg.png),("pdf",bg.pdf)):
            dest=self.root/("out."+mode)
            result=fn(str(self.html),digest,pin,str(dest))
            self.assertTrue(result["ok"],result)
            raw=dest.read_bytes()
            self.assertEqual(sha(raw),result["artifact_sha256"])
            bg._validate(raw,mode)
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode),0o600)
            self.assertEqual(dest.stat().st_nlink,1)


if __name__=="__main__":
    unittest.main()
