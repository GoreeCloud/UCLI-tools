import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from ucli import github

SYNTHETIC = 'github_pat_' + 'FAKE_TEST_VALUE_' * 3


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux-only GitHub candidate")
class GithubCandidateTests(unittest.TestCase):
    def setUp(self):
        p = patch.object(github, 'doctor', return_value={'github_cli_ready': True})
        p.start()
        self.addCleanup(p.stop)

    def test_fixed_invocation_and_sanitized_environment(self):
        def fake(args, env, cwd):
            self.assertEqual(args, ['/usr/bin/gh', 'api', '--hostname', 'github.com', 'user', '--jq', '.login'])
            self.assertNotIn(SYNTHETIC, ' '.join(args))
            self.assertEqual(env['GH_TOKEN'], SYNTHETIC)
            for name in ('GITHUB_TOKEN', 'BW_SESSION', 'GH_DEBUG', 'HTTPS_PROXY', 'GH_HOST'):
                self.assertNotIn(name, env)
            self.assertEqual(env['HOME'], env['GH_CONFIG_DIR'])
            self.assertEqual(os.stat(cwd).st_mode & 0o777, 0o700)
            return 0, b'GoreeCloud\n'
        with patch.dict(os.environ, {'GITHUB_TOKEN': 'FAKE_OLD', 'BW_SESSION': 'FAKE_SESSION', 'GH_DEBUG': 'api', 'HTTPS_PROXY': 'https://example.invalid'}), patch.object(github, '_run_bounded', side_effect=fake):
            r = github._verify_token(SYNTHETIC)
            self.assertTrue(r['authenticated'])
            self.assertNotIn(SYNTHETIC, str(r))
            self.assertEqual(os.environ['GITHUB_TOKEN'], 'FAKE_OLD')

    def test_reject_invalid_token_shapes_without_process(self):
        with patch.object(github, '_run_bounded') as run:
            for value in ('', 'ghp_fake', SYNTHETIC+'\n', ' '+SYNTHETIC, SYNTHETIC+'?', 'github_pat_'+'a'*241):
                with self.subTest(value=value[:12]), self.assertRaises(ValueError):
                    github._verify_token(value)
            run.assert_not_called()

    def test_provider_errors_and_wrong_identity_do_not_echo(self):
        for code, out in ((1, SYNTHETIC.encode()), (0, b'WrongAccount'), (0, b'GoreeCloud\nWrongAccount'), (0, b' GoreeCloud'), (0, b'GoreeCloud\r\n')):
            with patch.object(github, '_run_bounded', return_value=(code, out)):
                with self.assertRaisesRegex(ValueError, '^GitHub identity verification failed$'):
                    github._verify_token(SYNTHETIC)

    def test_timeout_and_missing_executable_sanitized(self):
        for err in (subprocess.TimeoutExpired([SYNTHETIC], 15), OSError(SYNTHETIC)):
            with patch.object(github, '_run_bounded', side_effect=err):
                with self.assertRaisesRegex(ValueError, '^GitHub identity verification unavailable$'):
                    github._verify_token(SYNTHETIC)

    def test_unapproved_executable_denied(self):
        with patch.object(github, 'doctor', return_value={'github_cli_ready': False}), patch.object(github, '_run_bounded') as run:
            with self.assertRaises(ValueError):
                github._verify_token(SYNTHETIC)
            run.assert_not_called()

    def test_noninteractive_does_not_prompt(self):
        with patch.object(github.sys.stdin, 'isatty', return_value=False), patch.object(github.getpass, 'getpass') as prompt:
            with self.assertRaisesRegex(ValueError, 'Private interactive terminal required'):
                github.verify()
            prompt.assert_not_called()

    def test_temporary_configuration_removed(self):
        seen = []
        def fake(args, env, cwd):
            seen.append(cwd)
            return 0, b'GoreeCloud'
        with patch.object(github, '_run_bounded', side_effect=fake):
            github._verify_token(SYNTHETIC)
        self.assertFalse(os.path.exists(seen[0]))


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux-only process runner")
class BoundedRunnerTests(unittest.TestCase):
    def run_child(self, code, timeout=2, cap=128):
        with tempfile.TemporaryDirectory() as cwd:
            return github._run_bounded([sys.executable, '-I', '-c', code],
                {'PATH': '/usr/bin:/bin', 'LANG': 'C'}, cwd, timeout, cap)

    def test_actual_child_fixed_output_and_stderr_discard(self):
        code, out = self.run_child("import sys; print('GoreeCloud'); print('synthetic stderr', file=sys.stderr)")
        self.assertEqual((code, out), (0, b'GoreeCloud\n'))

    def test_actual_child_output_limit(self):
        with self.assertRaisesRegex(ValueError, 'Provider output exceeded limit'):
            self.run_child("import os; os.write(1, b'x'*1000000)")

    def test_actual_child_timeout(self):
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.run_child('import time; time.sleep(20)', timeout=.2)
        self.assertLess(time.monotonic()-start, 3)

    def test_actual_child_exact_cap_and_nonzero_status(self):
        self.assertEqual(self.run_child("import os; os.write(1,b'x'*128); raise SystemExit(9)"), (9, b'x'*128))

    def test_descendant_holding_pipe_times_out(self):
        with self.assertRaises(TimeoutError):
            self.run_child('import os,time; pid=os.fork(); time.sleep(20) if pid==0 else None', timeout=.2)



if __name__ == '__main__':
    unittest.main()
