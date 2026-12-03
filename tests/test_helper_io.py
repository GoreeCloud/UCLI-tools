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
    def valid_response(self):
        return [
            {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18",
                "capabilities":{},"serverInfo":{"name":"goreecloud-opencloud-owner-local"}}},
            {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":json.dumps({"ok":True})}]}},
        ]

    def test_valid_protocol_exchange(self):
        response=self.valid_response()
        with patch("documentor.cloud.helper_check",return_value="/synthetic/helper"),patch("documentor.cloud.exchange",return_value="\n".join(map(json.dumps,response))) as invoke:
            self.assertEqual(cloud.call("/synthetic/helper","sample.md","opencloud_stat",{"path":"sample.md"}),{"ok":True})
            command,request=invoke.call_args.args
            self.assertEqual(command,["/synthetic/helper","--allow-path","sample.md"])
            self.assertEqual(len(request.splitlines()),3)

    def test_malformed_reply_fails_closed_and_sanitized(self):
        from copy import deepcopy
        good=self.valid_response()
        cases=[]
        for value in (None,[],True,42,"private diagnostic"):
            cases.append([value,good[1]])
            cases.append([good[0],value])
            cases.append([good[0],{"jsonrpc":"2.0","id":2,"result":value}])
        for changes in (
            {"id":True},{"id":1.0},{"jsonrpc":"1.0"},{"error":{"message":"private diagnostic"}},
        ):
            bad=deepcopy(good);bad[0].update(changes);cases.append(bad)
        for value in (None,[],True,42,"private diagnostic"):
            bad=deepcopy(good);bad[0]["result"]["serverInfo"]=value;cases.append(bad)
        for key,value in (("protocolVersion","wrong"),("capabilities",[])):
            bad=deepcopy(good);bad[0]["result"][key]=value;cases.append(bad)
        for value in (None,[],{},[None],[{}],[{"type":"image","text":"{}"}],
                      [{"type":"text","text":None}],[{"type":"text","text":"{}"},{"type":"text","text":"{}"}]):
            bad=deepcopy(good);bad[1]["result"]["content"]=value;cases.append(bad)
        for value in (True,None,0,"false",[],{}):
            bad=deepcopy(good);bad[1]["result"]["isError"]=value;cases.append(bad)
        frames=["\n".join(map(json.dumps,x)) for x in cases]
        for payload in ('{"ok":true,"ok":false}','{"ok":NaN}','{"ok":Infinity}','[]','null','"private diagnostic"'):
            bad=deepcopy(good);bad[1]["result"]["content"][0]["text"]=payload
            frames.append("\n".join(map(json.dumps,bad)))
        frames.append(json.dumps(good[0]).replace('"id": 1','"id": 1, "id": 1')+"\n"+json.dumps(good[1]))
        frames.append("\n".join(map(json.dumps,good+[good[1]])))
        for i,frame in enumerate(frames):
            with self.subTest(case=i),patch("documentor.cloud.helper_check",return_value="/synthetic/helper"),patch("documentor.cloud.exchange",return_value=frame) as invoke:
                with self.assertRaisesRegex(DocumentError,"read back before retry") as error:
                    cloud.call("/synthetic/helper","sample.md","opencloud_patch_text",{"path":"sample.md"},writable=True)
                self.assertEqual(str(error.exception),"OpenCloud adapter failed or result uncertain; read back before retry")
                self.assertEqual(invoke.call_count,1)

if __name__=="__main__":unittest.main()
