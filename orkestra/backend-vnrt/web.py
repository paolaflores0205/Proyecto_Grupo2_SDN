from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
import sys
sys.path.insert(0,"/opt/orkestra-live")
import network
import json,time
from pathlib import Path
page=Path('/opt/orkestra-live/index.html').read_bytes()
map_page=Path('/opt/orkestra-live/mapa.html').read_bytes()
lab=Path('/opt/orkestra-live/lab.html').read_bytes()
class Site(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_GET(self):
        if self.headers.get('Host','').split(':')[0] not in ('127.0.0.1','localhost'):
            return self.send_error(403)
        if self.path=='/':
            body,mime=lab,'text/html; charset=utf-8'
        elif self.path=='/mapa':
            body,mime=map_page,'text/html; charset=utf-8'
        elif self.path=='/retos':
            body,mime=page,'text/html; charset=utf-8'
        elif self.path=='/api/map':
            body,mime=network.read(),'application/json'
        elif self.path=='/api/live':
            try:
                data=json.loads(Path('/run/orkestra-live/sample.json').read_text())
                if not 0<=time.time()-data['at']<20:raise ValueError
                body,mime=json.dumps(data).encode(),'application/json'
            except (OSError,ValueError,KeyError):return self.send_error(503)
        else:return self.send_error(404)
        self.send_response(200)
        self.send_header('Content-Type',mime)
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)
class Server(ThreadingHTTPServer):
    def get_request(self):
        conn,addr=super().get_request()
        conn.settimeout(3)
        return conn,addr
Server(('127.0.0.1',8765),Site).serve_forever()
