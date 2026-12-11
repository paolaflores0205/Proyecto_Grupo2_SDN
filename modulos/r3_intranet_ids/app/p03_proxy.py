"""Proxy mTLS limitado a las operaciones empleadas por R1/R2 y R5."""
import http.client
import json
import re
import sys
from pathlib import Path
from p03_tls import JSONHandler, TLSConcurrentServer, server_context

def allowed(path, method):
    reads = {'/wm/core/controller/switches/json', '/wm/core/switch/all/flow/json',
             '/wm/staticflowpusher/list/all/json', '/wm/device/', '/wm/topology/links/json'}
    return ((method == 'GET' and (path in reads or re.fullmatch(r'/wm/core/switch/(?:[0-9a-f]{2}:){7}[0-9a-f]{2}/flow/json', path)))
            or (path == '/wm/staticflowpusher/json' and method in {'POST', 'DELETE'}))

def main(config='/etc/sdn-p03/proxy.json'):
    c = json.loads(Path(config).read_text())
    class Handler(JSONHandler):
        def dispatch(self):
            if not self.identity('sdn-p03-app') or self.client_address[0] != '192.168.0.20':
                self.reply(403, {'error': 'Identidad no autorizada'})
                return
            if self.command == 'GET' and self.path == '/health':
                self.reply(200, {'service': 'sdn-p03-proxy', 'mtls': True, 'upstream': '127.0.0.1:8080'})
                return
            if not allowed(self.path, self.command):
                self.reply(403, {'error': 'Operacion no autorizada'})
                return
            connection = None
            try:
                body = None
                if self.command in {'POST', 'DELETE'}:
                    body = self.body(2_000_000)
                    obj = json.loads(body)
                    if not isinstance(obj, dict) or not isinstance(obj.get('name'), str) or not obj['name'].startswith('g2-'):
                        raise ValueError('Nombre de regla fuera del proyecto')
                connection = http.client.HTTPConnection('127.0.0.1', 8080, timeout=5)
                connection.request(self.command, self.path, body, {'Content-Type': 'application/json'})
                response = connection.getresponse()
                payload = response.read(16_000_001)
                if len(payload) > 16_000_000:
                    raise ValueError('Respuesta excesiva')
                self.reply(response.status, json.loads(payload))
            except (ValueError, TypeError) as exc:
                self.reply(400, {'error': str(exc)})
            except Exception as exc:
                self.reply(502, {'error': type(exc).__name__})
            finally:
                if connection:
                    connection.close()
        do_GET = dispatch
        do_POST = dispatch
        do_DELETE = dispatch
    with TLSConcurrentServer(('192.168.0.10', 9444), Handler) as server:
        server.context = server_context(c)
        server.serve_forever()

if __name__ == '__main__':
    main(*sys.argv[1:])
