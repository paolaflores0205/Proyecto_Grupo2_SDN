"""Cliente y servidor TLS privado del laboratorio; no hay fallback a HTTP."""
import http.client
import json
import ssl
from pathlib import Path
from urllib.parse import urlsplit
from http.server import HTTPServer, ThreadingHTTPServer, BaseHTTPRequestHandler

class PrivateHTTPS:
    def __init__(self, config='/etc/sdn-p03/app-client.json'):
        c = json.loads(Path(config).read_text()) if isinstance(config, (str, Path)) else config
        u = urlsplit(c['url'])
        if u.scheme != 'https' or u.hostname != '192.168.0.10' or u.port != 9444 or u.path not in ('', '/') or u.username or u.password or u.query or u.fragment:
            raise ValueError('Endpoint privado no autorizado')
        self.host, self.port = u.hostname, u.port
        self.context = ssl.create_default_context(cafile=c['ca'])
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(c['cert'], c['key'])

    def __call__(self, path, method='GET', data=None):
        connection = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=6)
        try:
            body = None if data is None else json.dumps(data).encode()
            connection.request(method, path, body, {'Content-Type': 'application/json'})
            response = connection.getresponse()
            payload = response.read(16_000_001)
            if response.status != 200 or len(payload) > 16_000_000:
                raise RuntimeError('Respuesta privada no valida: HTTP '+str(response.status))
            return json.loads(payload)
        finally:
            connection.close()

def server_context(c):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(c['cert'], c['key'])
    context.load_verify_locations(c['ca'])
    context.verify_mode = ssl.CERT_REQUIRED
    return context

class TLSMixin:
    def get_request(self):
        raw, address = super().get_request()
        raw.settimeout(6)
        try:
            return self.context.wrap_socket(raw, server_side=True), address
        except Exception:
            raw.close()
            raise

class TLSServer(TLSMixin, HTTPServer):
    pass

class TLSConcurrentServer(TLSMixin, ThreadingHTTPServer):
    daemon_threads = True

class JSONHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    def identity(self, expected):
        cert = self.connection.getpeercert()
        names = [v for part in cert.get('subject', []) for k, v in part if k == 'commonName']
        return names == [expected]

    def reply(self, code, value):
        body = json.dumps(value, default=str).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def body(self, limit=65536):
        if self.headers.get('Transfer-Encoding'):
            raise ValueError('Transfer-Encoding no admitido')
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) != 1:
            raise ValueError('Content-Length obligatorio y unico')
        length = int(lengths[0])
        if not 0 < length <= limit:
            raise ValueError('Cuerpo fuera de limite')
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError('Cuerpo incompleto')
        return data

    def log_message(self, *args):
        pass
