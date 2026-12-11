"""DNS minimo del escenario E5: consultas y respuestas bien formadas."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from e5_dns import build_query, build_response, parse_query, parse_response  # noqa: E402

ZONE = {"portal.pucp.test": "203.0.113.80", "*.malware.example": "203.0.113.70"}


class E5Dns(unittest.TestCase):
    def test_5_13_1_query_roundtrip(self):
        """5.13.1 Normal: una consulta construida se lee igual (id, nombre en minusculas, tipo A)."""
        self.assertEqual(parse_query(build_query("Portal.PUCP.test", qid=42)), (42, "portal.pucp.test", 1))

    def test_5_13_2_wildcard_answer(self):
        """5.13.2 Normal: un subdominio de malware.example responde la IP del comodin."""
        qid, rcode, ips = parse_response(build_response(build_query("r7.descarga.malware.example", qid=7), ZONE))
        self.assertEqual((qid, rcode, ips), (7, 0, ["203.0.113.70"]))

    def test_5_13_3_unknown_is_nxdomain(self):
        """5.13.3 Limite: un nombre fuera de la zona devuelve NXDOMAIN (rcode 3) sin respuestas."""
        _, rcode, ips = parse_response(build_response(build_query("otro.test"), ZONE))
        self.assertEqual((rcode, ips), (3, []))

    def test_5_13_4_malformed(self):
        """5.13.4 Invalido: un paquete corto o una etiqueta vacia se rechazan con ValueError."""
        with self.assertRaises(ValueError):
            parse_query(b"\x00\x01")
        with self.assertRaises(ValueError):
            build_query("mal..nombre")


if __name__ == "__main__":
    unittest.main()
