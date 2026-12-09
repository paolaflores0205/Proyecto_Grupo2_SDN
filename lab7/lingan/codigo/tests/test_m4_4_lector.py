"""4.4 Integración simulada: lector de Floodlight y cálculo de punta a punta, sin red real."""
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import medir_vnrt
from medicion import read_snapshot

from .helpers import INVENTORY, REAL_SW2, SW1, SW2

COUNTERS = {"value": 0}


class FakeFloodlight(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == f"/wm/core/switch/{SW2}/port/json":
            n = COUNTERS["value"]
            body = {"port_reply": [{"port": [
                {"portNumber": "3", "receiveBytes": str(n), "transmitBytes": str(2 * n),
                 "receivePackets": str(n // 100), "transmitPackets": str(n // 50),
                 "durationSec": str(100 + n // 125_000), "durationNsec": "0"}]}]}
            data = json.dumps(body).encode()
            self.send_response(200)
        else:
            data = b"{}"
            self.send_response(500)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Reader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeFloodlight)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_4_4_1_snapshot_survives_a_failing_switch(self):
        """4.4.1 Contingencia: un switch que responde 500 queda en errores y el resto se lee igual."""
        COUNTERS["value"] = 1_000
        snap = read_snapshot(self.url, [SW2, SW1])
        self.assertIn((SW2, "3"), snap.samples)
        self.assertIn(SW1, snap.errors)

    def test_4_4_2_controller_down_is_reported(self):
        """4.4.2 Contingencia: con Floodlight apagado no hay excepción; cada switch queda con su error."""
        snap = read_snapshot("http://127.0.0.1:9", [SW2], timeout=1)
        self.assertEqual((snap.samples, list(snap.errors)), ({}, [SW2]))

    def test_4_4_3_end_to_end_two_readings(self):
        """4.4.3 Integración: dos lecturas por la API dan la tasa de h1 en el JSON de resultado."""
        COUNTERS["value"] = 0
        s0 = medir_vnrt.snapshot_dict(self.url)
        COUNTERS["value"] = 1_250_000            # +10 s en el reloj del switch
        s1 = medir_vnrt.snapshot_dict(self.url)
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "inv.json"
            inv.write_text(json.dumps(INVENTORY), encoding="utf-8")
            result = medir_vnrt.calculate(s0, s1, str(inv))
        h1 = result["hosts"]["h1"]
        self.assertEqual((result["intervalo_s"], h1["envia_bps"], h1["recibe_bps"]), (10.0, 1_000_000.0, 2_000_000.0))
        self.assertEqual(h1["puerto"], "sw2 p3")
        self.assertFalse(result["completo"])  # h2 y app no tuvieron lectura en este ensayo
        self.assertIn(SW1, result["errores"])

    def test_4_4_4_real_reply_shape(self):
        """4.4.4 Normal: la respuesta real de sw2 recortada pasa por el lector sin rechazos."""
        from medicion import parse_port_stats
        self.assertEqual(parse_port_stats(REAL_SW2, SW2, 0.0).rejected, [])


if __name__ == "__main__":
    unittest.main()
