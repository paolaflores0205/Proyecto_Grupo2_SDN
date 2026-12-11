"""HTTP de marcadores inocuos, sin servir archivos locales ni tocar el LMS."""
import argparse
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in {'/g2-r3-test', '/g2-r5-test', '/g2-normal'}:
            self.send_error(404)
            return
        body = json.dumps({'service': 'G2-ADRIAN-AVZ12', 'path': self.path}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        print(json.dumps({'timestamp': datetime.now(timezone.utc).isoformat(),
                          'client': self.client_address[0], 'path': self.path,
                          'trial_id': self.headers.get('X-Trial-ID'),
                          'message': format % args}), flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bind', choices=['192.168.10.101', '203.0.113.2'], required=True)
    p.add_argument('--port', type=int, choices=[8080, 8081], required=True)
    args = p.parse_args()
    with ThreadingHTTPServer((args.bind, args.port), Handler) as server:
        server.serve_forever()
