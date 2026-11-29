import http.client
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import proxy


class Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.path.encode())

    def do_POST(self):
        self.server.received = (self.path, self.headers, self.rfile.read(int(self.headers['Content-Length'])))
        self.send_response(201)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Connection', 'X-Remove')
        self.send_header('X-Remove', 'secret')
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *args):
        pass


class ProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
        cls.server = proxy.ProxyServer(('127.0.0.1', 0), proxy.ProxyHandler)
        cls.server.upstream = ('127.0.0.1', cls.upstream.server_port)
        cls.server.frontend = ('127.0.0.1', cls.upstream.server_port)
        for server in (cls.upstream, cls.server):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for server in (cls.server, cls.upstream):
            server.shutdown()
            server.server_close()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        conn.request(method, path, body, headers or {})
        response = conn.getresponse()
        result = (response.status, dict(response.getheaders()), response.read())
        conn.close()
        return result

    def test_forward_body_headers_and_response(self):
        status, headers, body = self.request('POST', '/v1/chat/completions', b'payload', {'Authorization': 'Bearer token', 'Connection': 'X-Strip', 'X-Strip': 'bad'})
        self.assertEqual((status, body), (201, b'{"ok":true}'))
        self.assertNotIn('X-Remove', headers)
        path, sent_headers, sent_body = self.upstream.received
        self.assertEqual((path, sent_body), ('/v1/chat/completions', b'payload'))
        self.assertEqual(sent_headers['Authorization'], 'Bearer token')
        self.assertNotIn('X-Strip', sent_headers)

    def test_frontend_and_docs_are_available_but_metrics_are_not(self):
        for path in ('/', '/assets/app.js', '/docs', '/openapi.json', '/v1/profile', '/v1/admin/policies'):
            with self.subTest(path=path):
                self.assertEqual(self.request('GET', path)[0], 200)
        self.assertEqual(self.request('GET', '/metrics')[0], 404)

    def test_profile_and_admin_routes_are_reachable_but_metrics_stays_private(self):
        self.assertEqual(self.request('GET', '/v1/profile')[0], 200)
        self.assertEqual(self.request('GET', '/v1/profile?key=example')[0], 404)
        self.assertEqual(self.request('GET', '/v1/admin/policies')[0], 200)
        self.assertEqual(self.request('GET', '/v1/admin/audit?limit=5')[0], 200)
        self.assertEqual(self.request('GET', '/v1/admin/audit/10-1')[0], 200)
        self.assertEqual(self.request('GET', '/v1/admin/audit/10-1/other')[0], 404)
        self.assertEqual(self.request('GET', '/v1/admin/audit/10%2d1')[0], 404)
        self.assertEqual(self.request('PUT', '/v1/admin/policies/guest', b'{}')[0], 501)
        self.assertEqual(self.request('PUT', '/v1/admin/audit/10-1', b'{}')[0], 404)
        self.assertEqual(self.request('GET', '/metrics')[0], 404)

    def test_rejects_paths_and_methods(self):
        for path in ('//v1/chat/completions', '/v1/chat/completions?', '/v1/chat/completions?x=1', '/v1/chat/completions/', '/v1/chat/%63ompletions', '/v1/../v1/chat/completions', 'http://gateway:8000/v1/chat/completions'):
            with self.subTest(path=path):
                self.assertEqual(self.request('POST', path, b'')[0], 404)
        for method in ('GET', 'HEAD', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'CUSTOM'):
            with self.subTest(method=method):
                self.assertEqual(self.request(method, '/v1/chat/completions')[0], 404)

    def test_rejects_oversize_and_chunked(self):
        self.assertEqual(self.request('POST', '/v1/chat/completions', b'', {'Content-Length': str(proxy.MAX_BODY + 1)})[0], 413)
        self.assertEqual(self.request('POST', '/v1/chat/completions', b'', {'Transfer-Encoding': 'chunked'})[0], 400)

    def test_unavailable_upstream_returns_502(self):
        server = proxy.ProxyServer(('127.0.0.1', 0), proxy.ProxyHandler)
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        server.upstream = sock.getsockname()
        sock.close()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
            conn.request('POST', '/v1/chat/completions', b'')
            self.assertEqual(conn.getresponse().status, 502)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    unittest.main()
