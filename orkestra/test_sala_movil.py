"""Pruebas locales con reloj controlado, sin VPN ni cambios en el laboratorio."""
import http.client
import ipaddress
import json
import threading
import unittest
from unittest.mock import patch

import sala_movil as mobile


class GuidedPresentationTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.room = mobile.Room(mobile.LOCAL, mobile.load_cases(), lambda: self.now, guided=True)
        code = self.room.presenter()["code"]
        _, data = self.room.request(mobile.LOCAL, "", "/movil/entrar", {"code": code})
        self.token = data["token"]

    def choose(self, case="r3"):
        self.room.request(mobile.LOCAL, self.token, "/movil/elegir", {"case": case})

    def control(self, action):
        uid = self.room.presenter()["round"]["id"]
        self.assertEqual(self.room.presentation(uid, action)[0], 200)

    def test_replay_starts_immediately_and_keeps_pause_and_pacing(self):
        self.choose()
        self.assertEqual(self.room.presenter()["round"]["phase"], "running")
        self.now += 1
        self.control("pause")
        step = self.room.presenter()["round"]["step"]
        self.now += 50
        self.assertEqual(self.room.presenter()["round"]["step"], step)
        self.control("next")
        self.assertEqual(self.room.presenter()["round"]["step"], step + 1)
        self.control("pause")
        self.now += 9
        self.assertEqual(self.room.presenter()["round"]["step"], step + 2)

    def test_replay_finishes_without_presenter_and_keeps_receipt(self):
        self.choose()
        uid = self.room.presenter()["round"]["id"]
        self.now = self.room._span(self.room.active)
        self.assertIsNone(self.room.presenter()["round"])
        data = self.room.request(mobile.LOCAL, self.token, "/movil/estado", {})[1]
        self.assertIsNotNone(data["result"])
        self.assertEqual(self.room.played, 1)
        self.assertEqual(self.room.presentation(uid, "finish")[0], 409)
        self.choose("r5")
        self.assertEqual(self.room.presenter()["round"]["phase"], "running")

    def test_live_result_preserves_measurement_without_replay(self):
        self.room.set_live(True)
        self.choose()
        # El ataque real arranca solo: no hace falta que el expositor confirme.
        uid, action = self.room.claim_launch()
        self.assertEqual(action, "r3_scan")
        measured = {"name": "Resultado", "outcome": "Confirmado",
                    "reaction": "0.8 s", "live": True}
        self.room.complete_launch(uid, measured)
        data = self.room.request(mobile.LOCAL, self.token, "/movil/estado", {})[1]
        self.assertEqual(data["result"], measured)
        self.assertEqual(self.room.played, 1)

    def test_live_timeout_does_not_claim_historical_success(self):
        self.room.set_live(True)
        self.choose()
        self.room.claim_launch()  # arranca solo; nadie confirma el resultado real
        self.now = mobile.LIVE_ROUND_TTL
        data = self.room.request(mobile.LOCAL, self.token, "/movil/estado", {})[1]
        self.assertIn("Sin resultado confirmado", data["result"]["outcome"])

    def test_two_visitors_share_one_guided_group_round_and_result(self):
        self.room.set_live(True)
        code = self.room.presenter()["code"]
        other_ip = "127.0.0.2"
        status, joined = self.room.request(other_ip, "", "/movil/entrar", {"code": code})
        self.assertEqual(status, 200)
        second = joined["token"]
        self.choose("r3group")
        self.assertIsNone(self.room.presenter()["round"])
        self.assertEqual(self.room.request(mobile.LOCAL, self.token, "/movil/elegir",
                                          {"case": "r3group"})[0], 409)
        self.room.request(other_ip, second, "/movil/elegir", {"case": "r3group"})
        self.assertEqual(set(self.room.active.players), {self.token, second})
        # Con los dos equipos listos arranca solo, sin confirmacion del expositor.
        self.assertEqual(self.room.presenter()["round"]["phase"], "running")
        self.assertEqual(self.room.claim_launch(), (self.room.active.uid, "r3_group"))
        self.assertIsNone(self.room.claim_launch())
        # Solo se inyecta un resultado de prueba en el estado local.
        result = {"name": "Resultado de prueba", "live": True,
                  "outcome": "Dos reglas verificadas", "reaction": "0.3 s"}
        self.room.complete_launch(self.room.active.uid, result)
        for ip, token in ((mobile.LOCAL, self.token), (other_ip, second)):
            status, data = self.room.request(ip, token, "/movil/estado", {})
            self.assertEqual(status, 200)
            self.assertEqual(data["result"], result)
        self.assertEqual(self.room.played, 1)


class RoomTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.room = mobile.Room(mobile.DEFAULT_HOTSPOT, mobile.load_cases(), lambda: self.now)
        self.ip = "192.168.137.2"

    def join(self, ip=None):
        pin = self.room.presenter()["code"]
        code, data = self.room.request(ip or self.ip, "", "/movil/entrar", {"code": pin})
        self.assertEqual(code, 200)
        return data["token"]

    def choose(self, token, case, ip=None):
        return self.room.request(ip or self.ip, token, "/movil/elegir", {"case": case})

    def state(self, token, ip=None):
        status, result = self.room.request(ip or self.ip, token, "/movil/estado", {})
        self.assertEqual(status, 200)
        self.assertNotIn("code", result)
        self.assertNotIn("192.168.", json.dumps(result))
        return result

    def test_pin_rotation_and_old_token(self):
        token = self.join()
        old = self.room.presenter()["code"]
        self.now += 120
        self.assertNotEqual(old, self.room.presenter()["code"])
        self.assertEqual(self.room.request(self.ip, "", "/movil/entrar", {"code": old})[0], 403)
        self.assertEqual(self.state(token)["state"], "ready")
        self.assertEqual(self.room.request("192.168.137.3", token, "/movil/estado", {})[0], 401)

    def test_attempt_limit(self):
        for expected in [403]*6 + [429]:
            status, _ = self.room.request(self.ip, "", "/movil/entrar", {"code": "invalido"})
            self.assertEqual(status, expected)
        self.now = 61
        self.assertTrue(self.join())

    def test_group_two_distinct_devices_and_result(self):
        first = self.join()
        self.assertEqual(self.choose(first, "r3group")[1]["state"], "pair")
        self.assertEqual(first, self.join())
        self.assertEqual(self.choose(first, "r3group")[0], 409)
        other = "192.168.137.3"
        second = self.join(other)
        self.assertEqual(self.choose(second, "r3group", other)[1]["state"], "play")
        self.assertEqual(self.state(first)["round"], self.room.presenter()["round"])
        self.now += mobile.REPLAY_TTL
        a, b = self.state(first), self.state(second, other)
        self.assertEqual(a["result"], b["result"])
        self.assertIn("mediana", b["result"]["reaction"])
        self.assertEqual(a["played"], 1)
        self.assertEqual(self.choose(first, "r5")[0], 409)

    def test_expired_pair_and_cancel(self):
        token = self.join()
        self.choose(token, "r3group")
        self.now += 25
        self.assertEqual(self.state(token)["state"], "ready")
        self.choose(token, "r3group")
        self.assertEqual(self.room.request(self.ip, token, "/movil/cancelar", {})[1]["pair"], 0)

    def test_queue_cooldowns_and_simulation(self):
        self.room = mobile.Room(mobile.LOCAL, mobile.load_cases(), lambda: self.now)
        first, second, third = self.join(), self.join(), self.join()
        self.assertEqual(self.choose(first, "r4meter")[1]["state"], "play")
        self.assertTrue(self.room.presenter()["round"]["simulated"])
        self.assertEqual(self.choose(second, "r5")[1]["position"], 1)
        self.assertEqual(self.choose(third, "r5")[1]["position"], 2)
        self.assertEqual(self.state(third)["eta"], 2*mobile.REPLAY_TTL)
        self.assertEqual(len(self.room.presenter()["upcoming"]), 2)
        self.now += mobile.REPLAY_TTL
        self.assertIsNone(self.state(first)["result"]["date"])
        self.assertEqual(self.state(second)["round"]["visitor"], "Visitante 02")
        self.assertEqual(self.state(third)["position"], 1)
        self.now += mobile.REPLAY_TTL
        self.assertEqual(self.state(third)["round"]["case"], "r5")
        self.assertEqual(self.state(third)["state"], "play")
        self.now += mobile.REPLAY_TTL
        self.assertEqual(self.state(first)["played"], 3)
        self.assertEqual(self.choose(first, "r5")[0], 200)
        self.now += 110
        self.room.presenter()
        self.assertEqual(self.choose(first, "r4")[1]["round"]["case"], "r4")
        self.now = 312
        self.room.presenter()
        self.assertEqual(self.choose(second, "r5")[0], 200)

    def test_live_r4_allowed_with_browsers_active(self):
        # Con el navegador real activo, los ataques reales de R4 (CASE_ACTIONS:
        # r4meter, r4) deben poder elegirse desde el celular; las reproducciones
        # r4 simuladas siguen bloqueadas por el navegador real.
        self.room = mobile.Room(mobile.LOCAL, mobile.load_cases(), lambda: self.now,
                                browsers=mobile.Browsers())
        token = self.join()
        self.assertEqual(self.choose(token, "r4meter")[0], 200)
        other_ip = "192.168.137.20"
        other = self.join(other_ip)
        self.assertEqual(self.choose(other, "r4normal", other_ip)[0], 400)

    def test_cancel_and_skip_disconnected(self):
        self.room = mobile.Room(mobile.LOCAL, mobile.load_cases(), lambda: self.now)
        a,b,c,d = [self.join() for _ in range(4)]
        for token in (a,b,c,d):
            self.choose(token,"r3")
        self.assertEqual(self.room.request(self.ip,a,"/movil/cancelar",{})[0],409)
        self.assertEqual(self.room.request(self.ip,b,"/movil/cancelar",{})[0],200)
        self.assertEqual(self.state(d)["position"],2)
        self.now = 10
        self.state(d)
        self.now = 46
        self.assertEqual(self.state(d)["state"],"play")
        self.assertIn("desconexión",self.state(c)["notice"])

    def test_simultaneous_same_case(self):
        from concurrent.futures import ThreadPoolExecutor
        people = [(self.join(ip),ip) for ip in (f"192.168.137.{i}" for i in range(2,22))]
        with ThreadPoolExecutor(max_workers=10) as pool:
            replies=list(pool.map(lambda pair:self.choose(pair[0],"r5",pair[1]),people))
        self.assertEqual(sorted(r[1]["position"] for r in replies),list(range(20)))
        self.assertEqual(len(set(r[1]["visitor"] for r in replies)),20)
        self.assertEqual(len(self.room.presenter()["upcoming"]),3)
        self.assertEqual(self.room.presenter()["queued"],19)

    def test_telemetry_requires_fresh_pairs(self):
        sample = {"ports": {"at": 300, "values": {"1.1": [0, 1], "1.2": [2, 3], "2.1": [-1, 4],
                   "3.4": [None, None], "4.1": [1, 2], "5.6": [0, 0], "6.7": [1, 1]}}}
        self.assertEqual(mobile.switch_sample(sample, 315), (3, 15))
        self.assertEqual(mobile.switch_sample(sample, 321), (None, 0))
        self.assertEqual(mobile.switch_sample({}, 321), (None, 0))

    def test_hotspot_off_never_defaults_to_lan(self):
        mgr = mobile.Manager("http://127.0.0.1:8765")
        with patch.object(mobile, "hotspot_interface", return_value=None):
            self.assertEqual(mgr.control("hotspot")[0], 409)
        self.assertEqual(mgr.status()["mode"], "off")
        self.assertIsNone(mgr.server)

    def test_history_contains_only_counts_and_expires(self):
        net = {"detector": {"at": 300, "history": [[0, "mitigate", "h1", "h2", True],
                                                   [0, "expire", "h1", "h2", True]]}}
        live = {"at": 298, "r3": [[1, 0, 1], [1, 0, 0]], "r5": [[2, 1, 2, 300, True, False],
                                                                [2, 1, 2, 300, True, True]]}
        counts, age = mobile.history_sample(net, live, 303)
        self.assertEqual(counts, {"r3": 1, "r4": 1, "r5": 1})
        self.assertEqual(age, 5)
        self.assertEqual(mobile.history_sample(net, live, 321), (None, 0))
        self.room.history, self.room.history_at = counts, 0
        self.room.switches, self.room.sampled = 5, 0
        token = self.join()
        self.assertEqual(self.state(token)["history"], counts)
        self.now = 21
        self.assertIsNone(self.state(token)["history"])
        self.assertIsNone(self.state(token)["switches"])

    def test_closed_room_ignores_old_session(self):
        token = self.join()
        self.now += mobile.IDLE_TTL + 1
        self.assertEqual(self.room.request(self.ip, token, "/movil/estado", {})[0], 410)


class GuestHTTPTests(unittest.TestCase):
    def setUp(self):
        room = mobile.Room(mobile.LOCAL, mobile.load_cases())
        self.server = mobile.GuestServer(ipaddress.IPv4Interface("127.0.0.1/32"), room,
                                         (mobile.ROOT / "movil.html").read_bytes(), port=0)
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, path, payload=None, token="", origin=None):
        host, port = self.server.server_address
        conn = http.client.HTTPConnection(host, port, timeout=3)
        headers = {"Origin": origin or f"http://{host}:{port}", "Content-Type": "application/json", "X-Sala": token}
        conn.request("GET" if payload is None else "POST", path, json.dumps(payload) if payload is not None else None, headers)
        response = conn.getresponse()
        result = response.status, response.read()
        conn.close()
        return result

    def test_guest_isolation(self):
        status, html = self.call("/movil")
        self.assertEqual(status, 200)
        self.assertNotIn(b"/browser", html)
        self.assertNotIn(b"192.168.", html)
        for path in ["/", "/browser", "/api/map", "/api/live", "/lab/status", "/expo/status", "/expo/qr.svg"]:
            self.assertEqual(self.call(path)[0], 404)
        for path in ["/lab/run", "/browser/auth", "/expo/control"]:
            self.assertEqual(self.call(path, {})[0], 404)
        self.assertEqual(self.call("/movil/estado")[0], 401)
        self.assertEqual(self.call("/movil/elegir", {"case": "r3"})[0], 401)
        self.assertEqual(self.call("/movil/entrar", {}, origin="http://otro.invalid")[0], 403)
        self.assertEqual(self.call("/movil/entrar", [0])[0], 400)
        self.assertEqual(self.call("/movil/entrar", {"code": "0"*140})[0], 400)

    def test_guest_choice(self):
        code = self.server.room.presenter()["code"]
        result, data = self.call("/movil/entrar", {"code": code})
        self.assertEqual(result, 200)
        token = json.loads(data)["token"]
        for bad in ({"case": "invalid"}, {"case": "r4", "more": 1}, {"case": []}):
            self.assertEqual(self.call("/movil/elegir", bad, token)[0], 400)
        result, data = self.call("/movil/elegir", {"case": "r4"}, token)
        self.assertEqual(result, 200)
        self.assertEqual(json.loads(data)["round"]["case"], "r4")
        self.assertNotIn("code", json.loads(data))


class LiveTests(unittest.TestCase):
    """Modo live: los retos de R3 lanzan ataques reales sobre el VNRT via el runner."""

    def setUp(self):
        self.now = 0
        self.room = mobile.Room(mobile.DEFAULT_HOTSPOT, mobile.load_cases(), lambda: self.now)
        self.room.set_live(True)
        self.ip = "192.168.137.2"

    def join(self, ip=None):
        pin = self.room.presenter()["code"]
        code, data = self.room.request(ip or self.ip, "", "/movil/entrar", {"code": pin})
        self.assertEqual(code, 200)
        return data["token"]

    def choose(self, token, case, ip=None):
        return self.room.request(ip or self.ip, token, "/movil/elegir", {"case": case})

    def state(self, token, ip=None):
        return self.room.request(ip or self.ip, token, "/movil/estado", {})[1]

    def test_r3_case_is_live_and_waits_for_real_result(self):
        token = self.join()
        self.assertTrue(self.state(token)["live"])
        round_ = self.choose(token, "r3")[1]["round"]
        self.assertTrue(round_["live"])
        self.assertFalse(round_["simulated"])
        self.assertEqual(round_["left"], mobile.LIVE_ROUND_TTL)
        # No termina al vencer ROUND_TTL normal: el turno live dura mas y espera el resultado real.
        self.now += mobile.ROUND_TTL + 1
        self.assertEqual(self.state(token)["state"], "play")
        self.assertIsNone(self.state(token)["result"])

    def test_claim_once_then_complete_closes_the_round(self):
        token = self.join()
        self.choose(token, "r3")
        self.assertEqual(self.room.claim_launch(), (self.room.active.uid, "r3_scan"))
        self.assertIsNone(self.room.claim_launch())  # no se lanza dos veces
        uid = self.room.active.uid
        self.room.complete_launch(uid, {"name": "Ataque real en el VNRT",
                                        "live": True, "outcome": "Bloqueado", "reaction": "1 s"})
        result = self.state(token)["result"]
        self.assertEqual(result["outcome"], "Bloqueado")
        self.assertTrue(result["live"])
        self.assertEqual(self.state(token)["played"], 1)

    def test_case_action_mapping(self):
        self.assertEqual(mobile.CASE_ACTIONS,
                         {"r3": "r3_scan", "r3sweep": "r3_sweep", "r3group": "r3_group",
                          "r4meter": "r4_bulk", "r4": "r4_flood",
                          "r5": "r5_attack", "r5phish": "r5_phishing", "r5nosig": "r5_nosig"})
        token = self.join()
        self.choose(token, "r3sweep")
        self.assertEqual(self.room.claim_launch()[1], "r3_sweep")

    def test_r4_overload_is_live_real_attack(self):
        # La sobrecarga de R4 (carga pesada) es un ataque real sobre el VNRT.
        token = self.join()
        round_ = self.choose(token, "r4meter")[1]["round"]
        self.assertTrue(round_["live"])
        self.assertEqual(self.room.claim_launch()[1], "r4_bulk")

    def test_non_action_case_is_not_live(self):
        # Un caso R4 sin accion real (navegacion normal) sigue siendo reproduccion.
        token = self.join()
        round_ = self.choose(token, "r4normal")[1]["round"]
        self.assertFalse(round_["live"])
        self.assertEqual(round_["left"], mobile.REPLAY_TTL)
        self.assertIsNone(self.room.claim_launch())

    def test_live_off_keeps_replay_behaviour(self):
        self.room.set_live(False)
        token = self.join()
        round_ = self.choose(token, "r3")[1]["round"]
        self.assertFalse(round_["live"])
        self.assertIsNone(self.room.claim_launch())
        self.now += mobile.REPLAY_TTL
        self.assertIsNotNone(self.state(token)["result"])


class ManagerLiveTests(unittest.TestCase):
    def make_manager(self):
        with patch.object(mobile.threading, "Thread"):
            return mobile.Manager("http://127.0.0.1:8765")

    def test_closed_room_cannot_report_real_mode(self):
        mgr = self.make_manager()
        self.assertFalse(mgr.status()["live"])
        code, status = mgr.set_live(True)
        self.assertEqual(code, 409)
        self.assertFalse(mgr.status()["live"])

    def test_presenter_reports_the_actual_room_mode(self):
        from types import SimpleNamespace
        mgr = self.make_manager()
        room = mobile.Room(mobile.LOCAL, mobile.load_cases())
        mgr.server = SimpleNamespace(room=room)
        self.assertFalse(mgr.status()["live"])
        code, status = mgr.set_live(True)
        self.assertEqual(code, 200)
        self.assertTrue(status["live"])
        self.assertTrue(room.presenter()["live"])
        room.set_live(False)
        self.assertFalse(mgr.status()["live"])

    def test_reopened_room_reports_replay_instead_of_a_cached_real_flag(self):
        from unittest.mock import Mock
        mgr = self.make_manager()
        def server(interface, room, page, portal_page=b""):
            result = Mock()
            result.room = room
            return result
        with patch.object(mobile.threading, "Thread"), \
             patch.object(mobile, "GuestServer", side_effect=server), \
             patch.object(mobile, "qr_for", return_value=None):
            self.assertEqual(mgr.control("preview")[0], 200)
            self.assertEqual(mgr.set_live(True)[0], 200)
            self.assertTrue(mgr.status()["live"])
            self.assertEqual(mgr.control("off")[0], 200)
            self.assertFalse(mgr.status()["live"])
            status, state = mgr.control("preview")
            self.assertEqual(status, 200)
            self.assertFalse(state["live"])
            self.assertFalse(mgr.server.room.presenter()["live"])


if __name__ == "__main__":
    unittest.main()
