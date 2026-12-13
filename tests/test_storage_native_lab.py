import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import storage_native_lab as native
from ucli.cli import main


class NativePolicyTests(unittest.TestCase):
    def test_parser_refuses_caller_target_and_apply(self):
        for argument in ('/dev/example', '--apply', '--backend=/tmp/example'):
            with self.subTest(argument=argument), patch.object(native, 'native_selftest') as execute:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    main(['storage','native-selftest',argument])
                self.assertEqual(error.exception.code,2)
                execute.assert_not_called()

    def test_non_linux_denial(self):
        with patch.object(native.sys,'platform','darwin'),self.assertRaisesRegex(ValueError,'requires Linux'):
            native._backend()

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux backend admission')
    def test_root_denial(self):
        with patch.object(native.os,'geteuid',return_value=0),self.assertRaisesRegex(ValueError,'non-root'):
            native._backend()

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux file semantics')
    def test_missing_backend_denial(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(native,'BACKEND',Path(directory)/'missing'),patch.object(native.os,'geteuid',return_value=1234):
                with self.assertRaisesRegex(ValueError,'backend unavailable'):
                    native._backend()

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux file semantics')
    def test_untrusted_backend_denial(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'backend'
            p.write_text('not an executable')
            p.chmod(0o777)
            with patch.object(native,'BACKEND',p),patch.object(native.os,'geteuid',return_value=1234):
                with self.assertRaisesRegex(ValueError,'not a trusted'):
                    native._backend()

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux file semantics')
    def test_regular_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            p=root/'image'
            with p.open('xb') as stream:
                os.fchmod(stream.fileno(),0o600)
                stream.truncate(native.IMAGE_BYTES)
            native._regular(p,root)
            alias=root/'alias'
            os.link(p,alias)
            with self.assertRaises(ValueError):
                native._regular(p,root)
            alias.unlink()
            alias.symlink_to(p)
            with self.assertRaises(ValueError):
                native._regular(alias,root)
            with self.assertRaises(ValueError):
                native._regular(p,root/'wrong')

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux synthetic workspace')
    def test_backend_failure_cleanup(self):
        seen=[]
        def fail(backend,directory):
            seen.append(directory)
            (directory/'scratch').write_text('synthetic')
            raise ValueError('injected refusal')
        with patch.object(native,'_backend',return_value='/fixed/backend'),patch.object(native,'_scenario',side_effect=fail):
            with self.assertRaisesRegex(ValueError,'injected refusal'):
                native.native_selftest()
        self.assertEqual(len(seen),1)
        self.assertFalse(seen[0].exists())

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux synthetic workspace')
    def test_capacity_refusal(self):
        with patch.object(native,'_backend',return_value='/fixed/backend'),patch.object(native.shutil,'disk_usage',return_value=type('Usage',(),{'free':0})()),patch.object(native,'_scenario') as execute:
            with self.assertRaisesRegex(ValueError,'capacity'):
                native.native_selftest()
            execute.assert_not_called()

    def test_native_error_sanitized(self):
        with patch.object(native,'_regular',return_value=(1,2)),patch.object(native.subprocess,'run',side_effect=subprocess.TimeoutExpired('private-command',15)):
            with self.assertRaisesRegex(ValueError,'synthetic native backend execution failed') as error:
                native._run('/fixed/backend',Path('/private'),Path('/private/image'),[])
            self.assertNotIn('private-command',str(error.exception))


@unittest.skipUnless(sys.platform.startswith('linux') and hasattr(os,'geteuid') and os.geteuid()!=0 and native.BACKEND.is_file(),
                     'optional installed native backend; independent host qualification required')
class NativeIntegrationTests(unittest.TestCase):
    def test_real_native_rehearsal(self):
        output=io.StringIO()
        with contextlib.redirect_stdout(output),contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['storage','native-selftest']),0)
        result=json.loads(output.getvalue())
        self.assertEqual([x['operation'] for x in result['operations']],['create','grow','shrink','delete'])
        for item in result['operations']:
            self.assertTrue(item['metadata_matches'])
            self.assertTrue(item['previous_image_unchanged'])
            self.assertTrue(item['usable_region_bytes_unchanged'])
        self.assertTrue(result['workspace_cleaned'])
        self.assertFalse(result['caller_target_supported'])
        self.assertFalse(result['execution_authorized'])
        self.assertFalse(result['disk_write_supported'])
