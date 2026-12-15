"""Pruebas unitarias para deteccion por comportamiento sin firma (reglas 7 y 8)."""
import json
import unittest
from datetime import datetime, timedelta, timezone

from r5.alerts import parse_ids_alert
from r5.decision import RepeatTracker, classify_alert
from r5.intel import ThreatIntel
from r5.model import Action
from tests.helpers import POLICY


class BehaviorNoSignatureTests(unittest.TestCase):
    def setUp(self):
        self.policy = POLICY
        self.intel = ThreatIntel(self.policy.whitelist, [])
        self.tracker = RepeatTracker(self.policy)
        self.t0 = datetime(2026, 12, 10, 15, 0, 0, tzinfo=timezone.utc)

    def _http_evt(self, offset_s: int, status: int, src: str = "203.0.113.99"):
        raw = {
            "timestamp": (self.t0 + timedelta(seconds=offset_s)).isoformat(),
            "event_type": "http",
            "src_ip": src,
            "dest_ip": "192.168.10.101",
            "proto": "TCP",
            "src_port": 40000 + offset_s,
            "dest_port": 8080,
            "http": {"hostname": "campus.test", "status": status, "url": f"/probe-{offset_s}"},
        }
        return parse_ids_alert(json.dumps(raw))

    def test_http_404_burst_blocks_without_signature(self):
        for i in range(7):
            d = classify_alert(self._http_evt(i, 404), self.intel, self.policy, self.tracker)
            self.assertEqual(d.action, Action.IGNORE)
        d8 = classify_alert(self._http_evt(7, 404), self.intel, self.policy, self.tracker)
        self.assertEqual(d8.action, Action.BLOCK)
        self.assertEqual(d8.policy_rule, 7)
        self.assertEqual(d8.block_ips, ("203.0.113.99",))

    def test_http_200_never_triggers_error_rule(self):
        for i in range(20):
            d = classify_alert(self._http_evt(i, 200), self.intel, self.policy, self.tracker)
            self.assertEqual(d.action, Action.IGNORE)

    def test_dns_long_label_tunneling_blocks_after_threshold(self):
        long_domain = "a" * 50 + ".tunnel.example"
        for i in range(2):
            raw = {
                "timestamp": (self.t0 + timedelta(seconds=i)).isoformat(),
                "event_type": "dns",
                "src_ip": "192.168.10.1",
                "dest_ip": "203.0.113.77",
                "proto": "UDP",
                "dns": {"rrname": long_domain},
            }
            d = classify_alert(parse_ids_alert(json.dumps(raw)), self.intel, self.policy, self.tracker)
            self.assertEqual(d.action, Action.WATCH)
            self.assertEqual(d.policy_rule, 8)
        raw3 = {
            "timestamp": (self.t0 + timedelta(seconds=2)).isoformat(),
            "event_type": "dns",
            "src_ip": "192.168.10.1",
            "dest_ip": "203.0.113.77",
            "proto": "UDP",
            "dns": {"rrname": long_domain},
        }
        d3 = classify_alert(parse_ids_alert(json.dumps(raw3)), self.intel, self.policy, self.tracker)
        self.assertEqual(d3.action, Action.BLOCK)
        self.assertEqual(d3.policy_rule, 8)
        self.assertEqual(d3.block_ips, ("203.0.113.77",))

    def test_brand_impersonation_phishing_blocks_without_blacklist(self):
        raw_http = {
            "timestamp": self.t0.isoformat(),
            "event_type": "http",
            "src_ip": "203.0.113.88",
            "dest_ip": "192.168.10.101",
            "proto": "TCP",
            "src_port": 44100,
            "dest_port": 8080,
            "http": {"hostname": "resguarda-cuenta-pucp.xyz", "status": 404, "url": "/resguardar"},
        }
        d_http = classify_alert(parse_ids_alert(json.dumps(raw_http)), self.intel, self.policy, self.tracker)
        self.assertEqual(d_http.action, Action.BLOCK)
        self.assertEqual(d_http.policy_rule, 9)
        self.assertEqual(d_http.block_ips, ("203.0.113.88",))

        raw_tls = {
            "timestamp": (self.t0 + timedelta(seconds=1)).isoformat(),
            "event_type": "tls",
            "src_ip": "192.168.10.1",
            "dest_ip": "203.0.113.89",
            "proto": "TCP",
            "src_port": 51200,
            "dest_port": 443,
            "tls": {"sni": "paideia-verificacion.site"},
        }
        d_tls = classify_alert(parse_ids_alert(json.dumps(raw_tls)), self.intel, self.policy, self.tracker)
        self.assertEqual(d_tls.action, Action.BLOCK)
        self.assertEqual(d_tls.policy_rule, 9)
        self.assertEqual(d_tls.block_ips, ("203.0.113.89",))

    def test_official_pucp_domain_never_blocked_by_phishing_rule(self):
        for host in ("pucp.edu.pe", "paideia.pucp.edu.pe", "campusvirtual.pucp.pe"):
            raw = {
                "timestamp": self.t0.isoformat(),
                "event_type": "http",
                "src_ip": "203.0.113.90",
                "dest_ip": "192.168.10.101",
                "proto": "TCP",
                "src_port": 44200,
                "dest_port": 8080,
                "http": {"hostname": host, "status": 200, "url": "/"},
            }
            d = classify_alert(parse_ids_alert(json.dumps(raw)), self.intel, self.policy, self.tracker)
            self.assertEqual(d.action, Action.IGNORE)


if __name__ == "__main__":
    unittest.main()
