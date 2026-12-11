"""E5 - "Internet de prueba" dentro del namespace del exterior (gw). Ejecutar como root en el netns.

  DNS falso     203.0.113.53:53/udp
  Sitio legit.  203.0.113.80:80   portal.pucp.test
  Malicioso 1   203.0.113.70:80   *.malware.example  (se llega por DNS)
  Malicioso 2   203.0.113.71:80   *.c2.test          (se llega directo por IP con Host malicioso)

Todo usa rangos y dominios de documentacion (RFC 5737 / RFC 2606).
Uso: ip netns exec g2-p03-exterior python3 e5_exterior.py --seconds 900
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e5_dns import build_response, parse_query  # noqa: E402

ZONE = {"portal.pucp.test": "203.0.113.80", "*.portal.pucp.test": "203.0.113.80",
        "*.malware.example": "203.0.113.70", "malware.example": "203.0.113.70",
        "*.c2.test": "203.0.113.71", "c2.test": "203.0.113.71"}
SITES = {"203.0.113.80": "Portal legitimo de prueba", "203.0.113.70": "Descarga maliciosa de prueba (inofensiva)",
         "203.0.113.71": "Servidor C2 de prueba (inofensivo)"}


def log(**rec):
    print(json.dumps({"t": round(time.time() * 1000, 1), **rec}, ensure_ascii=False), flush=True)


def dns_server(stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("203.0.113.53", 53))
    s.settimeout(0.5)
    while not stop.is_set():
        try:
            data, peer = s.recvfrom(512)
        except socket.timeout:
            continue
        try:
            _, name, _ = parse_query(data)
            s.sendto(build_response(data, ZONE), peer)
            log(servicio="dns", cliente=peer[0], nombre=name)
        except ValueError:
            continue


def http_server(ip, stop):
    text = SITES[ip]

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps({"sitio": text, "host": self.headers.get("Host")}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            log(servicio="http", ip=ip, cliente=self.client_address[0], host=self.headers.get("Host"))

    srv = ThreadingHTTPServer((ip, 80), H)
    srv.timeout = 0.5
    while not stop.is_set():
        srv.handle_request()
    srv.server_close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=900)
    a = ap.parse_args()
    stop = threading.Event()
    threads = [threading.Thread(target=dns_server, args=(stop,), daemon=True)]
    threads += [threading.Thread(target=http_server, args=(ip, stop), daemon=True) for ip in SITES]
    for t in threads:
        t.start()
    log(servicio="exterior", estado="listo", segundos=a.seconds)
    try:
        time.sleep(a.seconds)
    except KeyboardInterrupt:
        pass
    stop.set()
    log(servicio="exterior", estado="fin")


if __name__ == "__main__":
    main()
