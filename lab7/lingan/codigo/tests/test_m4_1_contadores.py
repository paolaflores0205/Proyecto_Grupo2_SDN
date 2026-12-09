"""4.1 parse_port_stats: lectura de contadores de puerto de Floodlight."""
import unittest

from medicion import parse_port_stats

from .helpers import REAL_SW2, SW2


class ParsePortStats(unittest.TestCase):
    def test_4_1_1_real_floodlight_reply(self):
        """4.1.1 Normal: la respuesta real de sw2 da una muestra por puerto físico y omite 'local'."""
        r = parse_port_stats(REAL_SW2, SW2, taken_at=10.0)
        self.assertEqual([s.port for s in r.samples], ["1", "6"])
        p1 = r.samples[0]
        self.assertEqual((p1.rx_bytes, p1.tx_bytes, p1.rx_packets, p1.tx_packets),
                         (123924276, 712899242, 261424, 494738))
        self.assertAlmostEqual(p1.duration_s, 267988.723)
        self.assertEqual(r.rejected, [])

    def test_4_1_2_alternative_field_names(self):
        """4.1.2 Normal: también acepta nombres snake_case y una respuesta sin duración (usa el reloj local)."""
        payload = {"port_reply": [{"port": [{"port_number": 3, "receive_bytes": "10", "transmit_bytes": "20",
                                             "receive_packets": "1", "transmit_packets": "2"}]}]}
        s = parse_port_stats(payload, SW2, taken_at=5.0).samples[0]
        self.assertEqual((s.port, s.rx_bytes, s.tx_bytes, s.duration_s, s.taken_at), ("3", 10, 20, None, 5.0))

    def test_4_1_3_invalid_entries_are_rejected_without_exceptions(self):
        """4.1.3 Inválido: respuestas rotas y contadores negativos, no numéricos o de más de 64 bits se descartan."""
        for payload in (None, [], {}, {"port_reply": "x"}, {"port_reply": [{"port": "x"}]}):
            with self.subTest(payload=payload):
                r = parse_port_stats(payload, SW2, 0.0)
                self.assertEqual(r.samples, [])
                self.assertTrue(r.rejected)
        bad = {"port_reply": [{"port": [
            {"portNumber": "2", "receiveBytes": "-5", "transmitBytes": "1", "receivePackets": "1", "transmitPackets": "1"},
            {"portNumber": "3", "receiveBytes": "abc", "transmitBytes": "1", "receivePackets": "1", "transmitPackets": "1"},
            {"portNumber": "4", "receiveBytes": str(2 ** 64), "transmitBytes": "1", "receivePackets": "1",
             "transmitPackets": "1"},
            {"receiveBytes": "1"}, "no-es-objeto"]}]}
        r = parse_port_stats(bad, SW2, 0.0)
        self.assertEqual(r.samples, [])
        self.assertEqual([p for p, _ in r.rejected], ["2", "3", "4", "?", "?"])


if __name__ == "__main__":
    unittest.main()
