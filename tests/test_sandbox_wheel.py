import base64,csv,hashlib,io,os,stat,sys,tempfile,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
from ucli import sandbox,sandbox_wheel

class WheelDispatchTests(unittest.TestCase):
    def test_fixed_runner(self):
        with patch.object(sandbox,"workspace",return_value={"ok":True}) as run:
            self.assertEqual(sandbox.wheel_check("private")["development_profile"],"python-wheel-integrity-v1")
            run.assert_called_once_with("private",["python3","-I","-B","-S","-c",sandbox_wheel.WHEEL_CHECK])

@unittest.skipUnless(sys.platform=="linux","Linux sandbox only")
class WheelLiveTests(unittest.TestCase):
    def setUp(self):
        if not sandbox.status()["available"]:
            self.skipTest("system isolation unavailable")
        t=tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.file=self.root/"sample-1.0-py3-none-any.whl"

    def wheel(self,extra=None,bad_hash=False,omit=False,link=False,duplicate=False):
        prefix="sample-1.0.dist-info/"
        record=prefix+"RECORD"
        members={"sample.py":b"raise RuntimeError('must not import')\n",
                 prefix+"WHEEL":b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
                 prefix+"METADATA":b"Metadata-Version: 2.1\nName: sample\nVersion: 1.0\n"}
        members.update(extra or {})
        rows=io.StringIO(newline="")
        writer=csv.writer(rows)
        for name,data in members.items():
            if omit and name=="sample.py":continue
            digest="sha256="+base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
            if bad_hash and name=="sample.py":digest="sha256=wrong"
            writer.writerow((name,digest,len(data)))
        writer.writerow((record,"",""))
        members[record]=rows.getvalue().encode()
        with zipfile.ZipFile(self.file,"w",compression=zipfile.ZIP_DEFLATED) as z:
            for n,d in members.items():
                if link and n=="sample.py":
                    info=zipfile.ZipInfo(n);info.create_system=3;info.external_attr=(stat.S_IFLNK|0o777)<<16;z.writestr(info,d)
                else:z.writestr(n,d)
            if duplicate:
                z.writestr("SAMPLE.py",b"duplicate")
        self.file.chmod(0o600)

    def check(self,expected):
        before=self.file.read_bytes()
        r=sandbox.wheel_check(str(self.root))
        self.assertEqual(r["ok"],expected,r)
        self.assertEqual(self.file.read_bytes(),before)
        self.assertEqual(list(self.root.iterdir()),[self.file])
        return r

    def test_valid_never_imported(self):
        self.wheel()
        self.assertIn("Wheel integrity checked: 4 members",self.check(True)["stdout"])

    def test_bad_hash_and_unrecorded_file(self):
        for options in ({"bad_hash":True},{"omit":True}):
            self.wheel(**options);self.check(False)

    def test_unsafe_members(self):
        for name in ("../escape","/absolute","sample.pth","x.so","hidden/.secret","sample-1.0.data/scripts/x"):
            self.wheel(extra={name:b"synthetic"});self.check(False)

    def test_link_and_case_collision(self):
        self.wheel(link=True);self.check(False)
        self.wheel(duplicate=True);self.check(False)

    def test_decompression_budget(self):
        self.wheel(extra={"oversized.txt":b"x"*(1024*1024+1)})
        self.check(False)

    def test_unsupported_tag(self):
        self.wheel(extra={"sample-1.0.dist-info/WHEEL":b"Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: py3-none-any\n"})
        self.check(False)
