"""Offline full-path tests; no real provider, vault session or GitHub token."""
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from types import SimpleNamespace
from unittest.mock import patch

from ucli import github, github_vault

ID = "00000000-0000-4000-8000-000000000001"
ORIGIN = "https://vault.example.test"
EMAIL = "synthetic@example.test"
TOKEN = "github_pat_" + "FAKE_INTEGRATION_VALUE_" * 2
SESSION = "SYNTHETIC_VAULT_SESSION"
REFUSAL = "Owner-local vault identity verification refused or unavailable"


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux-only process integration")
class VaultProcessIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ucli-synthetic-provider-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / ".local/bin"
        self.bin.mkdir(parents=True, mode=0o700)
        self.bin.parent.chmod(0o700)
        self.provider = self.bin / "gc-vault"
        self.bw = self.bin / "bw"
        self.gh = self.root / "fake-gh"
        self.log = self.root / "synthetic-call-log"
        self.write(self.bw, "#!/bin/sh\nexit 99\n")
        self.fixture()

    def write(self, path, text):
        path.write_text(text, encoding="utf-8")
        path.chmod(0o700)

    def digest(self, path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def fixture(self, mode="success"):
        # Real subprocesses, but only fixed synthetic Python programs.
        prelude = (
            "#!/usr/bin/python3\n"
            "import json, os, sys\n"
            f"LOG = {str(self.log)!r}\n"
            "def event(name):\n"
            "    with open(LOG, 'a', encoding='utf-8') as f: f.write(name+'\\n')\n"
        )
        self.write(self.provider, prelude + f"""
assert os.environ.get('BW_SESSION') == {SESSION!r}
assert not any(k in os.environ for k in ('GH_TOKEN','GITHUB_TOKEN','GH_DEBUG','PYTHONPATH','HTTPS_PROXY'))
assert os.environ['HOME'] == {str(self.root)!r}
assert os.stat(os.getcwd()).st_mode & 0o777 == 0o700
mode = {mode!r}
if sys.argv[1:] == ['status']:
    event('status')
    print(json.dumps({{'status': 'locked' if mode=='locked' else 'unlocked', 'serverUrl': {ORIGIN!r}, 'userEmail': {EMAIL!r}}}))
elif sys.argv[1:] == ['get','item',{ID!r}]:
    event('item')
    if mode == 'oversized':
        print('x'*65537)
    elif mode == 'failure':
        print({TOKEN!r}); sys.exit(1)
    else:
        print(json.dumps({{'id': 'wrong' if mode=='wrong' else {ID!r}, 'type':1, 'login':{{'password':{TOKEN!r}}}}}))
else:
    sys.exit(97)
""")
        self.write(self.gh, prelude + f"""
event('github')
assert sys.argv[1:] == ['api','--hostname','github.com','user','--jq','.login']
assert os.environ.get('GH_TOKEN') == {TOKEN!r}
assert not any(k in os.environ for k in ('BW_SESSION','GITHUB_TOKEN','GH_DEBUG','HTTPS_PROXY','PYTHONPATH'))
assert os.environ['HOME'] == os.environ['GH_CONFIG_DIR'] == os.getcwd()
assert os.stat(os.getcwd()).st_mode & 0o777 == 0o700
print('GoreeCloud')
""")

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def invoke(self, consent="VERIFY EXISTING ITEM", session=SESSION, wrapper_digest=None, remote=False):
        import pwd
        import resource
        # All process inputs synthetic. TTY/owner gates mocked, never a claim
        # that the fixture is an owner-local acceptance or a security sandbox.
        env = {"BW_SESSION":session, "GH_TOKEN":"FAKE_PARENT",
               "GITHUB_TOKEN":"FAKE_FALLBACK", "GH_DEBUG":"FAKE_DEBUG",
               "HTTPS_PROXY":"https://example.invalid", "PYTHONPATH":"FAKE_PATH"}
        if remote:
            env["SSH_TTY"] = "synthetic"
        prompts = [ID, ORIGIN, EMAIL, wrapper_digest or self.digest(self.provider),
                   self.digest(self.bw), consent]
        uid = os.getuid()
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, env, clear=True))
            stack.enter_context(patch.object(github_vault.os,"getuid",return_value=uid or 1000))
            stack.enter_context(patch.object(pwd,"getpwuid",return_value=SimpleNamespace(pw_dir=str(self.root))))
            stack.enter_context(patch.object(resource,"setrlimit"))
            for stream in (sys.stdin,sys.stdout,sys.stderr):
                stack.enter_context(patch.object(stream,"isatty",return_value=True))
            stack.enter_context(patch.object(github_vault.getpass,"getpass",side_effect=prompts))
            stack.enter_context(patch.object(github,"doctor",return_value={"github_cli_ready":True}))
            stack.enter_context(patch.object(github,"GH",self.gh))
            # On root-run Linux test containers, preserve real ownership
            # validation by testing _provider separately with actual UID.
            if uid == 0:
                provider = github_vault._provider
                def checked_provider(*args):
                    with patch.object(github_vault.os,"getuid",return_value=uid):
                        return provider(*args)
                stack.enter_context(patch.object(github_vault,"_provider",side_effect=checked_provider))
            result = github_vault.verify_vault()
            self.assertEqual(os.environ["BW_SESSION"],session)
            self.assertEqual(os.environ["GH_TOKEN"],"FAKE_PARENT")
            return result

    def test_full_handoff_with_actual_children(self):
        result = self.invoke()
        self.assertEqual(self.calls(),["status","item","github"])
        self.assertEqual(result,{"schema_version":1,"authenticated":True,
                         "expected_account":True,"persistent_authentication":False,
                         "vault_adapter_qualified":False,"vault_item_verified":True})
        self.assertNotIn(TOKEN,str(result))
        self.assertNotIn(SESSION,str(result))

    def test_consent_denial_no_child(self):
        with self.assertRaisesRegex(ValueError,REFUSAL):
            self.invoke(consent="DENY")
        self.assertEqual(self.calls(),[])

    def test_remote_refusal_no_child(self):
        with self.assertRaisesRegex(ValueError,"Remote or CI invocation refused"):
            self.invoke(remote=True)
        self.assertEqual(self.calls(),[])

    def test_missing_session_no_child(self):
        with self.assertRaisesRegex(ValueError,"Owner-local unlocked vault session required"):
            self.invoke(session="")
        self.assertEqual(self.calls(),[])

    def test_pin_mismatch_no_child(self):
        with self.assertRaisesRegex(ValueError,REFUSAL):
            self.invoke(wrapper_digest="0"*64)
        self.assertEqual(self.calls(),[])

    def test_locked_status_stops_before_read(self):
        self.fixture("locked")
        with self.assertRaisesRegex(ValueError,REFUSAL):
            self.invoke()
        self.assertEqual(self.calls(),["status"])

    def test_bad_provider_records_stop_before_github(self):
        for mode in ("wrong","oversized","failure"):
            with self.subTest(mode=mode):
                self.log.unlink(missing_ok=True)
                self.fixture(mode)
                with self.assertRaisesRegex(ValueError,REFUSAL) as err:
                    self.invoke()
                self.assertEqual(self.calls(),["status","item"])
                self.assertNotIn(TOKEN,str(err.exception))
                self.assertNotIn(SESSION,str(err.exception))

    def test_pin_rejects_nonprivate_and_links(self):
        original=self.digest(self.provider)
        self.provider.chmod(0o755)
        with self.assertRaises(ValueError):
            github_vault._pin(self.provider,original)
        self.provider.chmod(0o700)
        link=self.root/"link"
        link.symlink_to(self.provider)
        with self.assertRaises(ValueError):
            github_vault._pin(link,original)
        hard=self.root/"hard"
        os.link(self.provider,hard)
        with self.assertRaises(ValueError):
            github_vault._pin(self.provider,original)
