import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from r3_live import APP_READ, IDS_READ, Monitor

FLOODLIGHT_PATH = Path(__file__).resolve().parents[1] / "modulos" / "r3_intranet_ids" / "app"


class R3MonitorTests(unittest.TestCase):
    def test_observations_remain_distinct_from_signature_alerts(self):
        from datetime import datetime, timezone
        from types import SimpleNamespace
        now = 1797314400
        def event(sid, at=now-2, src="192.168.10.3"):
            return {"event_type": "alert", "alert": {"signature_id": sid},
                    "timestamp": datetime.fromtimestamp(at, timezone.utc).isoformat(),
                    "src_ip": src, "dest_ip": "192.168.10.101"}
        rows = [event(1103001), event(1103002), event(1103010),
                event(1103001, at=now-1000), event(1103001, src="203.0.113.2")]
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"eve.json"
            path.write_text("\n".join(json.dumps(row) for row in rows)+"\n", encoding="utf8")
            real_open = os.open
            with patch("os.open", side_effect=lambda _path, flags: real_open(path, flags)), \
                 patch.object(os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), create=True), \
                 patch.object(os, "O_NONBLOCK", getattr(os, "O_NONBLOCK", 0), create=True), \
                 patch("time.time", return_value=now), \
                 patch("subprocess.run", return_value=SimpleNamespace(stdout="active\nactive\n")), \
                 redirect_stdout(output):
                exec(IDS_READ, {})
        result = json.loads(output.getvalue())
        self.assertTrue(result["log_ok"])
        self.assertEqual([row["sid"] for row in result["alerts"]], [1103010])
        self.assertEqual({row["sid"] for row in result["observations"]}, {1103001, 1103002})
        self.assertEqual(len(result["observations"]), 2)
        self.assertEqual(result["sampled_at"], now)

    def test_reads_sources_independently(self):
        def reader(host, _script):
            if host.endswith(".30"):
                raise OSError()
            return {"ledger_ok": True}
        monitor = Monitor(reader)
        monitor.refresh()
        self.assertTrue(monitor.cache["app"]["ledger_ok"])
        self.assertEqual(monitor.cache["sensor"], {})

    def test_only_matching_live_drop_is_confirmed(self):
        now = 1797250000
        switch = "00:00:00:00:00:00:00:02"
        rule = {"switch": switch, "name": "g2-r3-demo", "actions": "", "priority": "30000",
                "in_port": "3", "eth_type": "0x0800", "ip_proto": "6",
                "ipv4_src": "192.168.10.1/32", "ipv4_dst": "192.168.10.101/32",
                "eth_src": "00:00:00:00:00:01", "hard_timeout": "60"}
        expected_match = {k: rule[k] for k in (
            "in_port", "eth_type", "ip_proto", "ipv4_src", "ipv4_dst", "eth_src"
        )}
        flow = {"tableId": "0", "priority": "30000", "match": expected_match,
                "instructions": {}, "idleTimeoutSec": "0", "hardTimeoutSec": "60",
                "durationSeconds": "14", "packetCount": "3"}

        from datetime import datetime, timezone
        def iso(value):
            return datetime.fromtimestamp(value, timezone.utc).isoformat()

        verdict = {"id_decision": "r3-case-1", "amenaza": "escaneo_puertos",
                   "switch": switch, "src_ip": "192.168.10.1",
                   "t_decision": iso(now - 14), "t_regla_verificada": iso(now - 14),
                   "accion": "bloqueo_verificado", "nombre_regla": rule["name"]}

        class Ledger:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def execute(self, *_args):
                return [(json.dumps(verdict), json.dumps(rule), 1, 0)]

        initial_path = sys.path[:]
        with patch.object(sys, "path", [str(FLOODLIGHT_PATH), *initial_path]):
            import floodlight

        for rows, expires, status in (
            ([flow], now + 46, "active"),
            ([{**flow, "match": {**expected_match, "in_port": "4"}}], now + 46, "unknown"),
            ([{**flow, "instructions": {"instruction_goto_table": "9"}}], now + 46, "unknown"),
            (None, now - 1, "unknown"),
            ([], now - 1, "removed"),
        ):
            with self.subTest(status=status, rows=rows):
                verdict["vence_en"] = iso(expires)
                output = io.StringIO()
                with patch.object(sys, "path", initial_path[:]), patch.object(sys, "dont_write_bytecode"), \
                     patch("time.time", return_value=now), patch("subprocess.run"), \
                     patch("sqlite3.connect", return_value=Ledger()), redirect_stdout(output), \
                     patch.object(floodlight, "LocalHTTP", return_value=lambda _path: {"flows": rows}):
                    exec(APP_READ, {})
                result = json.loads(output.getvalue())
                self.assertEqual(result["decisions"][0]["flow"], status)
                if status == "active":
                    self.assertEqual(result["decisions"][0]["packets"], 3)
