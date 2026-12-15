"""Resultados defensivos con datos locales. Ninguna prueba genera tráfico al VNRT."""
import copy
import io
import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from r3_evidence import assess, mobile_result


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.last = {"action": "r3_sweep", "ok": True, "started_at": 990,
                     "finished_at": 996, "elapsed_s": 6.3, "ts": "00:57:58",
                     "summary": "Texto del ejecutor que no confirma detección"}
        self.snapshot = {
            "at": 1000,
            "app": {"ledger_ok": True, "sampled_at": 999, "switches": ["sw2", "sw3"],
                    "policy": {"host_threshold": 4, "window_s": 10}, "decisions": []},
            "sensor": {"log_ok": True, "sampled_at": 999, "observations": [
                {"at": 992, "sid": 1103001, "src": "192.168.10.3", "dst": dst}
                for dst in ("192.168.10.10", "192.168.10.101", "192.168.10.102")
            ]},
        }
        self.decision = {"kind": "barrido_hosts", "src": "192.168.10.3", "at": 994,
                         "alert": 993, "verified": 993.8, "action": "bloqueo_verificado",
                         "flow": "active", "ends": 1053.8}

    def assess(self):
        return assess(self.last, self.snapshot, self.now)

    def test_five_attempts_do_not_become_a_detection(self):
        self.last["summary"] = "Barrido completado sobre 5 destinos distintos"
        result = self.assess()
        self.assertEqual(result["state"], "unconfirmed")
        self.assertEqual(result["observed_destinations"], 3)
        self.assertIn("umbral de R3 4 en 10 s", result["checks"]["sensor"])
        self.assertEqual(result["checks"]["detection"], "Sin confirmar")
        self.assertIsNone(result["reaction_s"])
        public = mobile_result(self.last, result)
        self.assertNotIn("5 destinos", json.dumps(public))
        self.assertNotIn("192.168.", json.dumps(public))
        self.assertIn("6.3 s de ejecución", public["execution_time"])
        self.assertIn("Sin tiempo", public["reaction"])

    def test_active_drop_requires_same_case_source_and_execution_period(self):
        for change in ({"kind": "escaneo_puertos"}, {"src": "192.168.10.2"},
                       {"at": 989}, {"alert": 989}, {"at": 1010}):
            with self.subTest(change=change):
                self.snapshot["app"]["decisions"] = [{**self.decision, **change}]
                self.assertEqual(self.assess()["state"], "unconfirmed")
        self.snapshot["app"]["decisions"] = [self.decision]
        result = self.assess()
        self.assertEqual(result["state"], "active")
        self.assertEqual(result["reaction_s"], 0.8)
        self.assertEqual(result["checked_at"], 999)

    def test_detection_installation_and_current_flow_are_separate(self):
        cases = [
            ({"action": "sin_bloqueo", "verified": None, "flow": "none"}, "detected"),
            ({"action": "error_mitigacion", "verified": None, "flow": "unknown"}, "detected"),
            ({"verified": 989}, "detected"),
            ({"flow": "unknown"}, "recorded"),
            ({"ends": 999}, "recorded"),
            ({"flow": "removed"}, "removed"),
        ]
        for changes, expected in cases:
            with self.subTest(changes=changes):
                self.snapshot["app"]["decisions"] = [{**self.decision, **changes}]
                self.assertEqual(self.assess()["state"], expected)

    def test_coordinated_case_requires_evidence_for_both_sources(self):
        self.last["action"] = "r3_group"
        row = {**self.decision, "kind": "ataque_coordinado", "incident": "same-incident",
               "dst": "192.168.10.10"}
        self.snapshot["app"]["decisions"] = [row]
        self.assertEqual(self.assess()["state"], "partial")
        self.snapshot["app"]["decisions"].append({**row, "src": "192.168.10.2"})
        self.assertEqual(self.assess()["state"], "active")

    def test_group_does_not_combine_independent_incidents_or_targets(self):
        self.last["action"] = "r3_group"
        first = {**self.decision, "kind": "ataque_coordinado", "incident": "same-incident",
                 "dst": "192.168.10.10"}
        second = {**first, "src": "192.168.10.2"}
        for change in ({"incident": "other-incident"}, {"incident": None},
                       {"dst": "192.168.10.101"}):
            with self.subTest(change=change):
                self.snapshot["app"]["decisions"] = [first, {**second, **change}]
                self.assertEqual(self.assess()["state"], "partial")

    def test_group_with_only_one_applied_rule_is_not_fully_mitigated(self):
        self.last["action"] = "r3_group"
        first = {**self.decision, "kind": "ataque_coordinado", "incident": "same-incident",
                 "dst": "192.168.10.10"}
        second = {**first, "src": "192.168.10.2", "verified": None,
                  "flow": "unknown", "action": "error_mitigacion"}
        self.snapshot["app"]["decisions"] = [first, second]
        result = self.assess()
        self.assertEqual(result["state"], "detected")
        self.assertIn("Parcial", result["checks"]["mitigation"])

    def test_unavailable_and_pre_execution_readings_do_not_mean_no_detection(self):
        self.snapshot["app"]["ledger_ok"] = False
        self.assertEqual(self.assess()["state"], "unavailable")
        self.snapshot["app"]["ledger_ok"] = True
        self.snapshot["app"]["sampled_at"] = 995
        self.assertEqual(self.assess()["state"], "pending")
        self.snapshot["app"]["sampled_at"] = 900
        self.assertEqual(self.assess()["state"], "unavailable")
        self.last.pop("started_at")
        self.assertEqual(self.assess()["state"], "unavailable")

    def test_no_confirmation_is_inferred_from_sensor_events_alone(self):
        self.snapshot["sensor"]["observations"].append({
            "at": 994, "sid": 1103001, "src": "192.168.10.3", "dst": "192.168.10.1"})
        self.assertEqual(self.assess()["state"], "unconfirmed")
        self.assertEqual(self.assess()["observed_destinations"], 4)

    def test_execution_failure_does_not_become_success(self):
        self.last["ok"] = False
        self.assertEqual(self.assess()["checks"]["execution"], "Terminó con error")
        public = mobile_result(self.last, None)
        self.assertIn("error", public["verification"]["checks"]["execution"])
        self.assertIsNone(assess({"action": "r1_check"}, self.snapshot, self.now))


class ReadOnlyStatusTests(unittest.TestCase):
    def test_status_reports_defense_without_executing_any_action(self):
        import orkestra_lab_runner as runner
        handler = runner.LabHandler.__new__(runner.LabHandler)
        handler.path = "/lab/status"
        handler._valid_host = Mock(return_value=True)
        handler._send_json = Mock()
        state = {"running": False, "action": None, "started_at": 0,
                 "last_result": {"action": "r3_sweep", "ok": True,
                                 "started_at": 990, "finished_at": 996}}
        snapshot = {"at": 999, "app": {"ledger_ok": True, "decisions": []}}
        with patch.dict(runner._state, state, clear=True), \
             patch.object(runner.time, "time", return_value=1000), \
             patch.object(runner.R3_MONITOR, "read", return_value=snapshot), \
             patch.object(runner, "_ssh_run") as executor:
            handler.do_GET()
            executor.assert_not_called()
        status, result = handler._send_json.call_args.args
        self.assertEqual(status, 200)
        self.assertTrue(result["last_result"]["ok"])
        self.assertEqual(result["defense"]["state"], "unconfirmed")

    def test_mobile_uses_assessment_and_never_raw_execution_output(self):
        import sala_movil as mobile
        with patch.object(mobile.threading, "Thread"):
            manager = mobile.Manager("http://fixture.invalid")
        http = Mock()
        status = {"running": False, "last_result": {
            "action": "r3_sweep", "ok": True, "elapsed_s": 6.3,
            "summary": "Mensaje engañoso con detalles internos"},
            "defense": {"state": "unconfirmed", "summary": "Detección sin confirmar",
                        "checks": {"execution": "Completada", "detection": "Sin confirmar",
                                   "mitigation": "Sin confirmar"}}}
        http.open.side_effect = [io.BytesIO(b"{}"), io.BytesIO(json.dumps(status).encode())]
        with patch.object(mobile.time, "sleep"):
            result = manager._launch(http, "r3_sweep")
        self.assertEqual(result["outcome"], "Detección sin confirmar")
        self.assertNotIn("detalles internos", json.dumps(result))
        self.assertIn("Sin tiempo", result["reaction"])

    def test_live_r4_result_confirms_mitigation_from_defense(self):
        # La sobrecarga de R4 trae su propia evidencia (la regla que instaló R4).
        # La tarjeta debe confirmar detección y mitigación, con el texto de R4.
        import sala_movil as mobile
        with patch.object(mobile.threading, "Thread"):
            manager = mobile.Manager("http://fixture.invalid")
        http = Mock()
        resumen = "Carga pesada: H2 sobrecargó el LMS. R4 lo detectó y mitigó a H2."
        status = {"running": False, "last_result": {
            "action": "r4_bulk", "ok": True, "elapsed_s": 15.8, "summary": resumen},
            "defense": {"state": "active", "checked_at": 123, "reaction_s": None,
                        "reaction": "R4 detectó la sobrecarga y bloqueó a H2 en SW2",
                        "summary": resumen,
                        "checks": {"execution": "Completada", "detection": "Confirmada en R4",
                                   "mitigation": "R4 instaló g2-r4-drop-h2-h5-all en SW2"}}}
        http.open.side_effect = [io.BytesIO(b"{}"), io.BytesIO(json.dumps(status).encode())]
        with patch.object(mobile.time, "sleep"):
            result = manager._launch(http, "r4_bulk")
        self.assertEqual(result["reaction"], "R4 detectó la sobrecarga y bloqueó a H2 en SW2")
        self.assertEqual(result["verification"]["checks"]["detection"], "Confirmada en R4")
        self.assertIn("g2-r4-drop-h2-h5-all", result["verification"]["checks"]["mitigation"])

    def test_r4_defense_depends_on_an_installed_rule(self):
        import orkestra_lab_runner as runner
        con = runner._r4_defense(True, "resumen", ["g2-r4-drop-h2-h5-all"], ["g2-r4-drop-h2-h5-all"])
        self.assertEqual(con["state"], "active")
        self.assertEqual(con["checks"]["detection"], "Confirmada en R4")
        self.assertIn("g2-r4-drop-h2-h5-all", con["checks"]["mitigation"])
        sin = runner._r4_defense(False, "resumen", [], [])
        self.assertEqual(sin["state"], "unconfirmed")
        self.assertEqual(sin["checks"]["detection"], "Sin confirmar")
        self.assertEqual(sin["checks"]["mitigation"], "Sin confirmar")

    def test_recorded_execution_has_full_timestamps(self):
        import orkestra_lab_runner as runner
        state = copy.deepcopy(runner._state)
        try:
            with patch.object(runner.time, "time", return_value=1000), \
                 patch.object(runner.time, "monotonic", return_value=50):
                runner._record_result("r3_sweep", 44, True, "Ejecución terminada")
            self.assertEqual(runner._state["last_result"]["started_at"], 994)
            self.assertEqual(runner._state["last_result"]["finished_at"], 1000)
        finally:
            runner._state.clear()
            runner._state.update(state)


class CoordinatedMapTests(unittest.TestCase):
    def test_map_groups_only_members_of_the_selected_incident_and_destination(self):
        source = Path(__file__).with_name("lab.html").read_text(encoding="utf8")
        functions = "function r3Node(row){" + source.split("function r3Node(row){", 1)[1].split(
            "\nfunction r3Network", 1)[0]
        row = {"kind": "ataque_coordinado", "incident": "shared", "dst": "192.168.10.10",
               "switch": "sw2", "port": 4, "flow": "removed"}
        members = [row, {**row, "port": 5, "flow": "active", "ends": 1060},
                   {**row, "port": 3, "incident": "unrelated"},
                   {**row, "port": 3, "dst": "192.168.10.101"}]
        view = {"now": 1000, "row": row, "decisions": members}
        driver = functions + "\nconsole.log(JSON.stringify(r3Cohort(" + json.dumps(view) + ")));"
        response = subprocess.run(["node"], input=driver.encode("utf8"),
                                  capture_output=True, check=True, timeout=10)
        result = json.loads(response.stdout)
        self.assertEqual(result["sources"], ["h2", "h3"])
        self.assertEqual(result["target"], "app")
        self.assertEqual(result["blockSwitch"], "sw2")
