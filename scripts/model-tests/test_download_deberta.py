import hashlib
import importlib.util
import contextlib
import io
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('downloader', Path(__file__).resolve().parents[1] / 'download_deberta.py')


class Handler(BaseHTTPRequestHandler):
    data = b'local test artifact'
    requests = []
    ignore_range = False

    def do_GET(self):
        self.requests.append(self.headers.get('Range'))
        start = int(self.headers['Range'][6:-1]) if self.headers.get('Range') and not self.ignore_range else 0
        self.send_response(206 if start else 200)
        if start:
            self.send_header('Content-Range', f'bytes {start}-{len(self.data)-1}/{len(self.data)}')
        self.send_header('Content-Length', str(len(self.data) - start))
        self.end_headers()
        self.wfile.write(self.data[start:])

    def log_message(self, *args):
        pass


class DownloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        self.module = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(self.module)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dest = Path(self.temp.name) / 'artifact'
        self.url = f'http://127.0.0.1:{self.server.server_port}/artifact'
        self.digest = hashlib.sha256(Handler.data).hexdigest()
        Handler.requests.clear()
        Handler.ignore_range = False

    def download(self, digest=None):
        self.module.download(self.url, self.dest, len(Handler.data), digest or self.digest)

    def test_download_and_skip_verified_file(self):
        self.download()
        self.download()
        self.assertEqual(self.dest.read_bytes(), Handler.data)
        self.assertEqual(len(Handler.requests), 1)

    def test_refuses_unknown_existing_file(self):
        self.dest.write_bytes(b'unknown')
        with self.assertRaisesRegex(Exception, 'existing'):
            self.download()
        self.assertEqual(self.dest.read_bytes(), b'unknown')

    def test_resume_partial_with_range(self):
        partial = self.dest.with_name(self.dest.name + '.part')
        partial.write_bytes(Handler.data[:5])
        partial.with_name(partial.name + '.meta').write_text(f'{len(Handler.data)} {self.digest}\n')
        self.download()
        self.assertEqual(Handler.requests, ['bytes=5-'])
        self.assertEqual(self.dest.read_bytes(), Handler.data)

    def test_bad_hash_never_published(self):
        with self.assertRaisesRegex(Exception, 'SHA-256') as error:
            self.download('0' * 64)
        self.assertFalse(self.dest.exists())
        self.assertTrue(self.dest.with_name(self.dest.name + '.part').exists())
        self.assertIn('manually', str(error.exception))
        self.assertIn(str(self.dest) + '.part.meta', str(error.exception))
        self.assertIn(str(self.dest) + '.part', str(error.exception))

    def test_recovers_matching_orphan_metadata(self):
        meta = self.dest.with_name(self.dest.name + '.part.meta')
        meta.write_text(f'{len(Handler.data)} {self.digest}\n')
        self.download()
        self.assertEqual(self.dest.read_bytes(), Handler.data)

    def test_refuses_unknown_orphan_metadata(self):
        meta = self.dest.with_name(self.dest.name + '.part.meta')
        meta.write_text('unknown')
        with self.assertRaisesRegex(RuntimeError, 'unknown'):
            self.download()
        self.assertEqual(meta.read_text(), 'unknown')
        self.assertFalse(self.dest.with_name(self.dest.name + '.part').exists())

    def test_help_shows_models_default(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
            self.module.main(['--help'])
        self.assertIn('models/deberta-v3-base-prompt-injection-v2', ''.join(output.getvalue().split()))

    def test_server_ignoring_range_preserves_partial(self):
        partial = self.dest.with_name(self.dest.name + '.part')
        partial.write_bytes(Handler.data[:5])
        partial.with_name(partial.name + '.meta').write_text(f'{len(Handler.data)} {self.digest}\n')
        Handler.ignore_range = True
        with self.assertRaisesRegex(RuntimeError, 'byte range'):
            self.download()
        self.assertEqual(partial.read_bytes(), Handler.data[:5])

    def test_unknown_partial_is_not_modified(self):
        partial = self.dest.with_name(self.dest.name + '.part')
        partial.write_bytes(b'unknown')
        with self.assertRaisesRegex(RuntimeError, 'unknown partial'):
            self.download()
        self.assertEqual(partial.read_bytes(), b'unknown')
