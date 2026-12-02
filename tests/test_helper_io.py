import json
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
from documentor.helper_io import exchange
from documentor import cloud
from documentor.formats import DocumentError

class HelperIO(unittest.TestCase):
    def cmd(self,source):
        return [sys.executable,"-c",source]
    def test_full_duplex_and_discarded_stderr(self):
        data=b"x"*200000
        result=exchange(self.cmd("import sys;sys.stderr.write('private diagnostic'*100000);sys.stderr.flush();sys.stdout.buffer.write(b'a'*100000);sys.stdout.flush();d=sys.stdin.buffer.read();sys.stdout.write(str(len(d)))"),data,timeout=5)
        self.assertEqual(result,"a"*100000+"200000")
    def test_live_limit_and_timeout(self):
        with self.assertRaises(ValueError):
            exchange(self.cmd("import sys,time;sys.stdout.buffer.write(b'x'*1000000);sys.stdout.flush();time.sleep(30)"),b"",timeout=3,limit=4096)
        start=time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            exchange(self.cmd("import time;time.sleep(30)"),b"",timeout=.2)
        self.assertLess(time.monotonic()-start,5)
    def test_descendant_pipe_timeout(self):
        start=time.monotonic()
        source="import subprocess,sys;subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);sys.exit(0)"
        with self.assertRaises(subprocess.TimeoutExpired):
            exchange(self.cmd(source),b"",timeout=.3)
        self.assertLess(time.monotonic()-start,5)
    def test_invalid_utf8_nonzero_and_early_exit(self):
        with self.assertRaises(UnicodeError):
            exchange(self.cmd("import sys;sys.stdout.buffer.write(b'\\xff')"),b"",timeout=2)
        with self.assertRaises(subprocess.CalledProcessError):
            exchange(self.cmd("raise SystemExit(3)"),b"",timeout=2)
        with self.assertRaises(OSError):
            exchange(self.cmd("pass"),b"x"*1000000,timeout=2)
    def test_bridge_uncertain_result_sanitized(self):
        with patch("documentor.cloud.helper_check",return_value="/synthetic/helper"),patch("documentor.cloud.exchange",side_effect=ValueError("private diagnostic")):
            with self.assertRaisesRegex(DocumentError,"read back before retry") as error:
                cloud.call("/synthetic/helper","sample.md","opencloud_stat",{"path":"sample.md"})
            self.assertNotIn("private diagnostic",str(error.exception))
    def test_valid_protocol_exchange(self):
        response=[{"id":1,"result":{"serverInfo":{"name":"goreecloud-opencloud-owner-local"}}},{"id":2,"result":{"content":[{"text":json.dumps({"ok":True})}]}}]
        with patch("documentor.cloud.helper_check",return_value="/synthetic/helper"),patch("documentor.cloud.exchange",return_value="\n".join(map(json.dumps,response))) as invoke:
            self.assertEqual(cloud.call("/synthetic/helper","sample.md","opencloud_stat",{"path":"sample.md"}),{"ok":True})
            command,request=invoke.call_args.args
            self.assertEqual(command,["/synthetic/helper","--allow-path","sample.md"])
            self.assertEqual(len(request.splitlines()),3)
if __name__=="__main__":unittest.main()
