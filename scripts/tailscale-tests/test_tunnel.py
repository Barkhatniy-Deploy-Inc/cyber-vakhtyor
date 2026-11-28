import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TunnelScripts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = os.environ.copy()
        self.env.update(PATH=self.tmp.name + os.pathsep + self.env['PATH'], LOG=self.tmp.name + '/log')
        docker = Path(self.tmp.name) / 'docker'
        docker.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$LOG"
case "$*" in
  'compose config --environment') printf '%s\\n' "TS_AUTHKEY=${KEY:-}" ;;
  'compose --profile tunnel up -d tailscale') : ;;
  'compose --profile tunnel exec -T tailscale tailscale status --json') printf '%s\\n' "$STATUS" ;;
  'compose --profile tunnel exec -T tailscale tailscale funnel status --json') printf '%s\\n' "$FUNNEL" ;;
  *) exit 1 ;;
esac
''')
        docker.chmod(0o755)
        self.env['STATUS'] = json.dumps({'BackendState': 'Running', 'Self': {'DNSName': 'demo.tail123.ts.net.'}})
        self.env['FUNNEL'] = json.dumps({'AllowFunnel': {'demo.tail123.ts.net:443': True}, 'Web': {'demo.tail123.ts.net:443': {'Handlers': {'/': {'Proxy': 'http://tunnel-proxy:8080'}}}}})

    def run_script(self, name):
        return subprocess.run(['sh', str(ROOT / 'scripts' / name)], env=self.env, capture_output=True, text=True)

    def test_start_requires_key_and_never_prints_it(self):
        result = self.run_script('start-tunnel.sh')
        self.assertNotEqual(result.returncode, 0)
        self.env['KEY'] = 'tskey-secret-value'
        result = self.run_script('start-tunnel.sh')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(self.env['KEY'], result.stdout + result.stderr)
        self.assertIn('up -d tailscale', Path(self.env['LOG']).read_text())

    def test_url_requires_enabled_funnel_and_valid_status(self):
        result = self.run_script('tunnel-url.sh')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'https://demo.tail123.ts.net')
        self.env['FUNNEL'] = '{}'
        result = self.run_script('tunnel-url.sh')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('https://', result.stdout)
        self.env['STATUS'] = 'not json secret'
        result = self.run_script('tunnel-url.sh')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('secret', result.stdout + result.stderr)

    def test_url_rejects_unexpected_handlers_or_disabled_funnel(self):
        authority = 'demo.tail123.ts.net:443'
        for handlers, enabled in [
            ({'/': {'Proxy': 'http://other:8080'}}, True),
            ({'/other': {'Proxy': 'http://tunnel-proxy:8080'}}, True),
            ({'/': {'Proxy': 'http://tunnel-proxy:8080'}, '/other': {'Text': 'oops'}}, True),
            ({'/': {'Text': 'oops'}}, True),
            ({'/': {'Proxy': 'http://tunnel-proxy:8080'}}, False),
        ]:
            with self.subTest(handlers=handlers, enabled=enabled):
                self.env['FUNNEL'] = json.dumps({'AllowFunnel': {authority: enabled}, 'Web': {authority: {'Handlers': handlers}}})
                result = self.run_script('tunnel-url.sh')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')


if __name__ == '__main__':
    unittest.main()
