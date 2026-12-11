"""Unit tests for R4 v2 Fase 3: Suricata L7 DoS correlation + CIC-DDoS2019 taxonomy."""
import json
import tempfile
import unittest
from pathlib import Path

from r4_adaptive import AttackFamily, analyze_bpp, classify_cic_ddos2019, compute_risk_score
from r4_role_lookup import StaticRoleLookup
from r4_suricata_bridge import StaticSuricataFeed, SuricataAlertFeed, SuricataDosAlert
from sdn_r4 import R4Engine
from test_r4_fase2_meters_roles import _fase2_config
from test_sdn_r4 import FakeFloodlight, TOPOLOGY


class TestSuricataFeedAndCICTaxonomy(unittest.TestCase):
    def test_suricata_eve_feed_parses_dos_filters_non_dos_and_respects_ttl(self):
        now = 1795840000.0
        with tempfile.TemporaryDirectory() as tmp:
            feed_file = Path(tmp) / "suricata_dos_alerts.jsonl"
            records = [
                # Valid recent L7 DoS alert
                {
                    "timestamp": "2026-11-28T04:26:30.000000+0000",
                    "ts_epoch": now - 10.0,
                    "event_type": "alert",
                    "src_ip": "192.168.10.2",
                    "dest_ip": "192.168.10.101",
                    "alert": {
                        "signature": "ET DOS Possible HTTP Slowloris Attack",
                        "signature_id": 2010935,
                        "category": "Attempted Denial of Service",
                    },
                },
                # Non-DoS alert (must be ignored by R4)
                {
                    "ts_epoch": now - 5.0,
                    "event_type": "alert",
                    "src_ip": "192.168.10.1",
                    "dest_ip": "192.168.10.101",
                    "alert": {
                        "signature": "GPL SCAN SSH Version map attempt",
                        "signature_id": 2001219,
                        "category": "Attempted Information Leak",
                    },
                },
                # Expired DoS alert (> 60 s old, must be ignored)
                {
                    "ts_epoch": now - 120.0,
                    "event_type": "alert",
                    "src_ip": "192.168.10.3",
                    "dest_ip": "192.168.10.101",
                    "alert": {
                        "signature": "ET DOS UDP Flood",
                        "signature_id": 9400001,
                        "category": "Denial of Service",
                    },
                },
            ]
            # Use pure epoch via ts_epoch by omitting ISO timestamp on record 0
            records[0].pop("timestamp")
            feed_file.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

            feed = SuricataAlertFeed(str(feed_file), alert_ttl_s=60.0, wall_clock=lambda: now)
            hit = feed.get_alert("192.168.10.2", "192.168.10.101")
            self.assertIsNotNone(hit)
            self.assertIn("Slowloris", hit.signature)
            self.assertIsNone(feed.get_alert("192.168.10.1", "192.168.10.101"))
            self.assertIsNone(feed.get_alert("192.168.10.3", "192.168.10.101"))

    def test_suricata_feed_graceful_missing_file(self):
        feed = SuricataAlertFeed("/nonexistent/suricata_dos_alerts.jsonl")
        self.assertIsNone(feed.get_alert("192.168.10.2", "192.168.10.101"))
        self.assertEqual(feed.active_alerts(), [])

    def test_cic_ddos2019_attack_families(self):
        bpp_small = analyze_bpp(64 * 2500, 2500, pps=2500.0)
        bpp_bulk = analyze_bpp(1350 * 1500, 1500, pps=1500.0)
        self.assertEqual(
            classify_cic_ddos2019(bpp=bpp_small, pps=2500, mbps=1.3, ip_proto=17, dst_port=5201),
            AttackFamily.UDP_FLOOD,
        )
        self.assertEqual(
            classify_cic_ddos2019(bpp=bpp_small, pps=2500, mbps=1.3, ip_proto=6, dst_port=443),
            AttackFamily.SYN_FLOOD,
        )
        self.assertEqual(
            classify_cic_ddos2019(bpp=bpp_bulk, pps=1500, mbps=16.0, ip_proto=17, dst_port=123),
            AttackFamily.AMPLIFICATION_DRDOS,
        )
        self.assertEqual(
            classify_cic_ddos2019(bpp=bpp_bulk, pps=1500, mbps=16.0, ip_proto=6, dst_port=443),
            AttackFamily.LEGIT_BULK_TRANSFER,
        )
        self.assertEqual(
            classify_cic_ddos2019(bpp=bpp_bulk, pps=50, mbps=0.2, ids_alert=True),
            AttackFamily.HTTP_L7_DOS,
        )

    def test_low_volume_suricata_l7_alert_forces_immediate_drop(self):
        t = [100.0]
        fl = FakeFloodlight()
        alert = SuricataDosAlert(
            src_ip="192.168.10.2",
            dest_ip="192.168.10.101",
            signature="ET DOS HTTP Slowloris Flood",
            signature_id=9400002,
            category="Attempted Denial of Service",
            ts_epoch=1795840000.0,
        )
        eng = R4Engine(
            _fase2_config(),
            TOPOLOGY,
            fl,
            store=None,
            clock=lambda: t[0],
            role_lookup=StaticRoleLookup({"192.168.10.2": "docente"}),
            suricata_feed=StaticSuricataFeed({"192.168.10.2": alert}),
        )
        eng.step()  # init
        t[0] += 1.0
        # Almost zero volumetric traffic (0.2 Mb/s, 20 pps) — yet Suricata L7 alert triggers immediate DROP!
        fl.sw3[4]["tx_bytes"] += int(0.2 * 1e6 / 8.0)
        fl.sw3[4]["tx_pkts"] += 20
        res = eng.step()
        self.assertEqual(len(res["actions"]), 1)
        act = res["actions"][0]
        self.assertEqual(act["mitigation_type"], "drop")
        self.assertEqual(act["reason"], "suricata_l7_dos")
        self.assertEqual(act["attack_family"], "suricata_http_l7_dos")
        self.assertEqual(act["server"], "h5")
        self.assertGreaterEqual(act["risk_score"], 50)
        self.assertEqual(fl.pushed[0]["priority"], "1600")
        self.assertEqual(fl.pushed[0]["actions"], "")


if __name__ == "__main__":
    unittest.main()
