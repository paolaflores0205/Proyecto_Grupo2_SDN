"""R2-03 translate_policy: flujos OpenFlow por politica; el deny gana sobre el permit."""
import unittest

from access import Client, Decision, PolicyEntry, effective_actions, translate_policy

from .access_helpers import LMS, NOTAS

H2 = Client(ip="192.168.10.2", mac="fa:16:3e:a1:30:9f", switch_dpid="00:00:00:00:00:00:00:02", in_port=4)


def out_port(resource):
    return 1  # en sw2, todo recurso de la red de datos sale hacia sw1 por el puerto 1


class TranslatePolicy(unittest.TestCase):
    def test_2_2_1_deny_wins_over_permit(self):
        """2.2.1 Normal (R2-03): con PERMIT y DENY sobre el mismo trafico, el drop queda con mayor prioridad."""
        flows = translate_policy([PolicyEntry("Docente", NOTAS, Decision.PERMIT),
                                  PolicyEntry("Docente", NOTAS, Decision.DENY)], H2, out_port)
        by_kind = {f["name"].rsplit("-", 1)[-1]: f for f in flows}
        self.assertEqual((by_kind["permit"]["priority"], by_kind["permit"]["actions"]), ("400", "output=1"))
        self.assertEqual((by_kind["deny"]["priority"], by_kind["deny"]["actions"]), ("450", ""))
        self.assertEqual(list(effective_actions(flows).values()), [""])  # el switch descarta

    def test_2_2_2_permit_matches_exact_session(self):
        """2.2.2 Normal: un permiso coincide con puerto, MAC e IP del terminal y con IP y puerto del recurso."""
        (flow,) = translate_policy([PolicyEntry("Estudiante", LMS, Decision.PERMIT)], H2, out_port)
        expected = {"in_port": "4", "eth_src": "fa:16:3e:a1:30:9f", "eth_type": "0x0800", "ip_proto": "6",
                    "ipv4_src": "192.168.10.2", "ipv4_dst": "192.168.10.101", "tcp_dst": "443"}
        self.assertEqual({k: flow[k] for k in expected}, expected)
        self.assertEqual(flow["switch"], "00:00:00:00:00:00:00:02")

    def test_2_2_3_duplicates_and_invalid_decisions(self):
        """2.2.3 Limite / invalido: politicas repetidas no duplican flujos; una decision invalida se rechaza."""
        same = PolicyEntry("Estudiante", LMS, Decision.PERMIT)
        self.assertEqual(len(translate_policy([same, same], H2, out_port)), 1)
        with self.assertRaises(ValueError):
            translate_policy([PolicyEntry("Estudiante", LMS, "ALLOW")], H2, out_port)


if __name__ == "__main__":
    unittest.main()
