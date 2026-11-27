import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
ENTRYPOINT = ROOT / 'infrastructure/ngrok/entrypoint.sh'


class EntrypointTests(unittest.TestCase):
    def run_entrypoint(self, **variables):
        with tempfile.TemporaryDirectory() as directory:
            fake = pathlib.Path(directory) / 'ngrok'
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\ncat "$4"\n')
            fake.chmod(0o755)
            env = {'PATH': directory + ':/usr/bin:/bin', 'TMPDIR': directory}
            env.update(variables)
            return subprocess.run(['/bin/sh', str(ENTRYPOINT)], env=env, text=True,
                                  capture_output=True)

    def test_missing_credentials_rejected(self):
        result = self.run_entrypoint(NGROK_AUTHTOKEN='token')
        self.assertNotEqual(result.returncode, 0)

    def test_reject_unsafe_or_short_credentials(self):
        for username, password in [('user', 'short'), ('bad:user', 'password1'),
                                   ('user', 'password\n1')]:
            result = self.run_entrypoint(NGROK_AUTHTOKEN='token',
                                         NGROK_BASIC_AUTH_USER=username,
                                         NGROK_BASIC_AUTH_PASSWORD=password)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(password, result.stderr)

    def test_policy_is_required_and_credentials_not_in_arguments(self):
        result = self.run_entrypoint(NGROK_AUTHTOKEN='token',
                                     NGROK_BASIC_AUTH_USER='demo',
                                     NGROK_BASIC_AUTH_PASSWORD='password1')
        self.assertEqual(result.returncode, 0, result.stderr)
        args, policy = result.stdout.split('on_http_request:', 1)
        self.assertIn('--traffic-policy-file', args)
        self.assertNotIn('password1', args)
        self.assertIn('basic-auth', policy)
        self.assertIn('enforce: true', policy)
        self.assertIn('demo:password1', policy)

    def test_missing_token_rejected(self):
        result = self.run_entrypoint(NGROK_BASIC_AUTH_USER='demo',
                                     NGROK_BASIC_AUTH_PASSWORD='password1')
        self.assertNotEqual(result.returncode, 0)

    def test_policy_denies_other_methods_and_paths(self):
        result = self.run_entrypoint(NGROK_AUTHTOKEN='token',
                                     NGROK_BASIC_AUTH_USER='demo',
                                     NGROK_BASIC_AUTH_PASSWORD='password1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("req.url.path != '/v1/chat/completions' || req.method != 'POST'", result.stdout)

    def test_token_is_not_emitted_by_entrypoint(self):
        result = self.run_entrypoint(
            NGROK_AUTHTOKEN='static-token-must-not-appear',
            NGROK_BASIC_AUTH_USER='demo',
            NGROK_BASIC_AUTH_PASSWORD='password1',
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('static-token-must-not-appear', result.stdout)
        self.assertNotIn('static-token-must-not-appear', result.stderr)

    def test_entrypoint_has_shell_syntax_and_fails_closed_before_ngrok(self):
        syntax = subprocess.run(
            ['/bin/sh', '-n', str(ENTRYPOINT)],
            text=True,
            capture_output=True,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        source = ENTRYPOINT.read_text()
        self.assertIn('set -eu', source)
        self.assertIn('NGROK_AUTHTOKEN', source)
        self.assertLess(source.index('[ -n "${NGROK_AUTHTOKEN:-}" ] || fail'), source.index('exec ngrok '))


if __name__ == '__main__':
    unittest.main()
