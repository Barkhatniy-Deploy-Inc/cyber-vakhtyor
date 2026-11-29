"""Small, deliberately restrictive HTTP proxy for the chat endpoint."""
import http.client
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 10 * 1024 * 1024
TIMEOUT = 30
PATH = b'/v1/chat/completions'
ADMIN_AUDIT = re.compile(rb'/v1/admin/audit(?:\?limit=[0-9]{1,3}|/[0-9]{1,20}-[0-9]{1,20})?')
ADMIN_POLICY = re.compile(rb'/v1/admin/policies/[a-z0-9][a-z0-9_-]{0,63}')
HOP_HEADERS = frozenset(('connection', 'keep-alive', 'proxy-authenticate',
                         'proxy-authorization', 'te', 'trailer',
                         'transfer-encoding', 'upgrade', 'proxy-connection'))


def filtered_headers(headers):
    excluded = set(HOP_HEADERS)
    for value in headers.get_all('Connection', []):
        excluded.update(item.strip().lower() for item in value.split(','))
    return [(key, value) for key, value in headers.items() if key.lower() not in excluded]


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    upstream = ('gateway', 8000)
    frontend = ('frontend', 80)

    def handle_error(self, request, client_address):
        # Never print request contents or credentials in a traceback.
        pass


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        super().setup()
        self.connection.settimeout(TIMEOUT)

    def log_message(self, *args):
        pass

    def reject(self, status):
        self.close_connection = True
        self.send_response_only(status)
        self.send_header('Content-Length', '0')
        self.send_header('Connection', 'close')
        self.end_headers()

    def __getattr__(self, name):
        if name.startswith('do_'):
            return lambda: self.reject(404)
        raise AttributeError(name)

    def handle_expect_100(self):
        # Do not invite clients to send bodies before validating the request.
        self.reject(417)
        return False

    def do_GET(self):
        parts = self.raw_requestline.rstrip(b'\r\n').split(b' ')
        if len(parts) != 3 or parts[0] != b'GET':
            return self.reject(404)
        path = parts[1]
        if path in (b'/docs', b'/openapi.json', b'/v1/profile', b'/v1/admin/policies') or ADMIN_AUDIT.fullmatch(path):
            upstream = self.server.upstream
        elif path == b'/' or (path.startswith(b'/assets/') and b'..' not in path and b'%' not in path and b'?' not in path):
            upstream = self.server.frontend
        else:
            return self.reject(404)
        self.forward('GET', path.decode('ascii'), upstream, None)

    def do_POST(self):
        # BaseHTTPRequestHandler normalizes leading // in self.path. Check the
        # actual request-target bytes instead, before any URL parsing.
        parts = self.raw_requestline.rstrip(b'\r\n').split(b' ')
        if len(parts) != 3 or parts[0] != b'POST' or parts[1] != PATH:
            return self.reject(404)
        self._forward_body('POST', PATH.decode('ascii'))

    def do_PUT(self):
        parts = self.raw_requestline.rstrip(b'\r\n').split(b' ')
        if len(parts) != 3 or parts[0] != b'PUT' or not ADMIN_POLICY.fullmatch(parts[1]):
            return self.reject(404)
        self._forward_body('PUT', parts[1].decode('ascii'))

    def _forward_body(self, method, path):
        lengths = self.headers.get_all('Content-Length', [])
        if self.headers.get_all('Transfer-Encoding') or len(lengths) != 1:
            return self.reject(400)
        length = lengths[0]
        if not length.isascii() or not length.isdecimal() or len(length) > 10:
            return self.reject(400)
        length = int(length)
        if length > MAX_BODY:
            return self.reject(413)
        try:
            body = self.rfile.read(length)
        except (OSError, TimeoutError):
            return self.reject(408)
        if len(body) != length:
            return self.reject(400)

        self.forward(method, path, self.server.upstream, body)

    def forward(self, method, path, upstream, body):
        connection = http.client.HTTPConnection(*upstream, timeout=TIMEOUT)
        started = False
        try:
            connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for key, value in filtered_headers(self.headers):
                if key.lower() not in ('host', 'content-length'):
                    connection.putheader(key, value)
            connection.putheader('Host', '%s:%s' % upstream)
            if body is not None:
                connection.putheader('Content-Length', str(len(body)))
            connection.endheaders(body)
            response = connection.getresponse()
            self.send_response_only(response.status)
            for key, value in filtered_headers(response.headers):
                if key.lower() != 'content-length':
                    self.send_header(key, value)
            # Close-delimited framing permits streaming without buffering.
            self.send_header('Connection', 'close')
            self.end_headers()
            started = True
            self.close_connection = True
            while True:
                chunk = response.read1(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except (OSError, http.client.HTTPException, ValueError):
            if not started:
                try:
                    self.reject(502)
                except OSError:
                    pass
            self.close_connection = True
        finally:
            connection.close()


if __name__ == '__main__':
    ProxyServer(('0.0.0.0', 8080), ProxyHandler).serve_forever()
