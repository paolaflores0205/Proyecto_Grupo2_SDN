"""Unit tests for R4 v2 Fase 2: 2-level OpenFlow 1.3 METER vs DROP + Role Awareness."""
import copy
import unittest

from r4_role_lookup import RoleLookup, StaticRoleLookup
from sdn_r4 import R4Engine
from test_sdn_r4 import CONFIG, FakeFloodlight, TOPOLOGY


def _fase2_config():
    cfg = copy.deepcopy(CONFIG)
    cfg.update(
        {
            "meter_enabled": True,
            "meter_rule_prefix": "g2-r4-meter-",
            "meter_priority": 1550,
            "meter_id": 101,
            "meter_timeout_s": 30,
        }
    )
    return cfg


class TestR4Fase2MetersAndRoles(unittest.TestCase):
    def _make_engine(self, roles=None):
        self.t = 100.0
        self.fl = FakeFloodlight()
        role_lookup = StaticRoleLookup(roles or {})
        eng = R4Engine(
            _fase2_config(),
            TOPOLOGY,
            self.fl,
            store=None,
            clock=lambda: self.t,
            role_lookup=role_lookup,
        )
        eng.step()  # initialize baseline counters
        return eng

    def _advance(self, eng, h5_mbps=0.0, h5_pps=0, h2_mbps=0.0, h2_pps=0, h1_mbps=0.0, h1_pps=0):
        self.t += 1.0
        self.fl.sw3[4]["tx_bytes"] += int(h5_mbps * 1e6 / 8.0)
        self.fl.sw3[4]["tx_pkts"] += int(h5_pps)
        self.fl.sw2[3]["rx_bytes"] += int(h1_mbps * 1e6 / 8.0)
        self.fl.sw2[3]["rx_pkts"] += int(h1_pps)
        self.fl.sw2[4]["rx_bytes"] += int(h2_mbps * 1e6 / 8.0)
        self.fl.sw2[4]["rx_pkts"] += int(h2_pps)
        return eng.step()

    def test_docente_bulk_large_packet_gets_meter_not_drop(self):
        eng = self._make_engine({"192.168.10.2": "docente"})
        # 18 Mb/s with ~1350 B packets -> ~1667 pps (< 2500 pps), bulk_large_packet
        for _ in range(3):
            res = self._advance(eng, h5_mbps=18.0, h5_pps=1667, h2_mbps=18.0, h2_pps=1667)
        self.assertEqual(len(res["actions"]), 1)
        act = res["actions"][0]
        self.assertEqual(act["mitigation_type"], "meter")
        self.assertEqual(act["client_role"], "docente")
        self.assertTrue(act["rule_name"].startswith("g2-r4-meter-h2-h5"))
        self.assertEqual(len(self.fl.pushed), 1)
        rule = self.fl.pushed[0]
        self.assertEqual(rule["priority"], "1550")
        self.assertEqual(rule["instruction_goto_meter"], "101")
        self.assertEqual(rule["instruction_apply_actions"], "output=1")
        self.assertNotIn("actions", rule)

    def test_small_packet_flood_gets_hard_drop(self):
        eng = self._make_engine({"192.168.10.2": "visitante"})
        # 64-byte packets at 2300 pps (~1.18 Mb/s) -> triggers pps threshold + small_packet_flood
        for _ in range(3):
            res = self._advance(eng, h5_mbps=1.2, h5_pps=2300, h2_mbps=1.2, h2_pps=2300)
        self.assertEqual(len(res["actions"]), 1)
        act = res["actions"][0]
        self.assertEqual(act["mitigation_type"], "drop")
        self.assertEqual(act["client_role"], "visitante")
        self.assertTrue(act["rule_name"].startswith("g2-r4-drop-h2-h5"))
        rule = self.fl.pushed[0]
        self.assertEqual(rule["priority"], "1600")
        self.assertEqual(rule["actions"], "")

    def test_compromised_docente_small_packet_flood_still_dropped(self):
        # Role awareness must NEVER exempt a compromised teacher host from a clear L3/L4 flood.
        eng = self._make_engine({"192.168.10.2": "docente"})
        for _ in range(3):
            res = self._advance(eng, h5_mbps=1.6, h5_pps=3000, h2_mbps=1.6, h2_pps=3000)
        self.assertEqual(len(res["actions"]), 1)
        act = res["actions"][0]
        self.assertEqual(act["mitigation_type"], "drop")
        self.assertEqual(act["client_role"], "docente")
        self.assertEqual(self.fl.pushed[0]["priority"], "1600")

    def test_alumno_bulk_upload_gets_meter_and_h1_unaffected(self):
        eng = self._make_engine({"192.168.10.2": "alumno", "192.168.10.1": "alumno"})
        for _ in range(3):
            res = self._advance(
                eng,
                h5_mbps=18.5,
                h5_pps=1700,
                h2_mbps=18.0,
                h2_pps=1650,
                h1_mbps=0.5,
                h1_pps=50,
            )
        self.assertEqual(len(res["actions"]), 1)
        self.assertEqual(res["actions"][0]["client"], "h2")
        self.assertEqual(res["actions"][0]["mitigation_type"], "meter")

    def test_role_lookup_graceful_fallback(self):
        rl = RoleLookup(None)
        self.assertIsNone(rl.get_role("192.168.10.2"))
        rl2 = RoleLookup("/nonexistent/path/db_ro.json")
        self.assertIsNone(rl2.get_role("192.168.10.2"))
        srl = StaticRoleLookup({"192.168.10.2": "DOCENTE"})
        self.assertEqual(srl.get_role("192.168.10.2"), "docente")
        self.assertIsNone(srl.get_role("192.168.10.99"))


if __name__ == "__main__":
    unittest.main()
