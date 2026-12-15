"""Consultas acotadas y evidencia defensiva con HTTP, tiempo y SSH sustituidos."""
import copy
import io
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import sala_movil as m
from navegador_movil import Browsers
from r4_probe import bounded_https, probe_result
from r4_observation import observe


class HttpLimitsTests(unittest.TestCase):
    def setUp(self):
        self.now, self.calls = 0, []

    def sleep(self, seconds):
        self.now += seconds

    def open(self, request, timeout):
        self.calls.append((self.now, request.full_url, timeout))
        result = io.BytesIO(b"x" * 100000)
        result.code = 200
        return result

    def test_request_count_interval_and_byte_caps(self):
        data = bounded_https(SimpleNamespace(open=self.open), "lms", "read", lambda: self.now, self.sleep)
        self.assertEqual([c[0] for c in self.calls], [0, 2, 4])
        self.assertTrue(all(c[1] == "https://192.168.10.101/" and c[2] == 2 for c in self.calls))
        self.assertEqual(data["bytes"], 3*65536)
        self.assertTrue(data["complete"])
        self.assertEqual(probe_result(dict(data, html="privado"), "read"), data)

    def test_failure_does_not_repeat_and_does_not_claim_drop(self):
        def fail(*args, **kw):
            raise OSError("private data")
        data = bounded_https(SimpleNamespace(open=fail), "notas", "read", lambda: self.now, self.sleep)
        self.assertEqual(len(data["requests"]), 1)
        self.assertEqual(data["requests"][0]["http_code"], 0)
        self.assertFalse(data["complete"])
        self.assertNotIn("private", str(data))
        self.assertNotIn("drop", str(data))

    def test_no_arbitrary_targets_or_user_selected_sizes(self):
        for target, profile in (("https://example.invalid", "single"), ("portal", "read"), ("lms", "flood")):
            with self.assertRaises(ValueError):
                bounded_https(SimpleNamespace(open=self.open), target, profile)
        self.assertEqual(self.calls, [])

    def test_deadline_stops_more_requests(self):
        def slow(request, timeout):
            result = self.open(request, timeout)
            self.now += 12
            return result
        data = bounded_https(SimpleNamespace(open=slow), "lms", "read", lambda: self.now, self.sleep)
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(data["complete"])


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.samples = {"ports": (999, {"2.4": [100, 200]}),
                        "services": (999, {"h5": [65, 5, 500]}),
                        "defense": (999, [["h2", "h5", "meter", 30]]),
                        "flows": (999, {"rules": [["h2", "h5", "METER", 0, 1550, 12]]}),
                        "events": (999, [[998, "meter", "h2", "h5", True, False],
                                         [990, "mitigate", "h2", "h5", True, False],
                                         [998, "mitigate", "h3", "h5", True, False]]),
                        "alerts": (999, [[998, "h3", "h5", 1]])}

    def read(self):
        return observe(self.samples, "h2", "h5", 997, 999, 1000)

    def test_same_pair_rule_and_window_required(self):
        sample = self.read()
        self.assertEqual(sample["rule"]["state"], "verified")
        self.assertEqual(sample["rule"]["packets"], 12)
        self.assertEqual([e["kind"] for e in sample["events"]], ["meter"])
        self.assertEqual(sample["ids"], 0)
        self.assertAlmostEqual(sample["port"]["rx_mbps"], .0008)
        for row in (["h3", "h5", "METER", 0, 1550, 12],
                    ["h2", "h5", "DROP", 0, 30000, 12],
                    ["h2", "h4", "METER", 0, 1550, 12]):
            self.samples["flows"] = (999, {"rules": [row]})
            self.assertEqual(self.read()["rule"]["state"], "unconfirmed")

    def test_expired_or_missing_sources_cannot_confirm(self):
        self.samples["flows"] = (970, {"rules": [["h2", "h5", "METER", 0, 1550, 12]]})
        self.assertEqual(self.read()["rule"]["state"], "unconfirmed")
        self.samples["defense"] = (970, [["h2", "h5", "meter", 30]])
        self.assertEqual(self.read()["rule"]["state"], "unknown")
        self.samples["services"] = (970, {"h5": [65, 5, 500]})
        self.assertIsNone(self.read()["service"])


class GuidedProbeTests(unittest.TestCase):
    def setUp(self):
        self.now, self.calls = 0, []
        def transport(host, lease, operation, **kw):
            self.calls.append((host, operation, kw))
            if operation == "r4_probe":
                count = 3 if kw["profile"] == "read" else 1
                return {"requests": [{"http_code": 200, "bytes": 80, "elapsed_ms": 10}]*count,
                        "elapsed_ms": 4050 if count == 3 else 10}
            return {}
        self.pool = Browsers(transport)
        self.room = m.Room(m.LOCAL, m.load_cases(), lambda: self.now, self.pool, guided=True)
        code = self.room.presenter()["code"]
        self.tokens = [self.room.request(m.LOCAL, "", "/movil/entrar", {"code": code})[1]["token"] for _ in range(4)]

    def phone(self, i=0, case=None):
        result, data = self.room.request(m.LOCAL, self.tokens[i], "/movil/"+("elegir" if case else "estado"),
                                         {"case": case} if case else {})
        self.assertEqual(result, 200)
        return data

    def done(self):
        deadline = time.monotonic()+2
        while time.monotonic() < deadline:
            with self.room.lock:
                if all(t.finished is not None for t in self.room.running):
                    return
            time.sleep(.005)
        self.fail("Consulta local no completada")

    def test_phone_selection_starts_one_probe_without_presenter(self):
        data = self.phone(case="r4readlms")
        self.assertTrue(data["round"]["live"])
        self.assertTrue(data["round"]["probe"])
        self.assertEqual(data["round"]["phase"], "running")
        self.assertFalse(data["round"]["manual_start"])
        self.assertIsNone(self.room.claim_launch())
        self.room.samples["ports"] = (time.time(), {"2.3": [10, 20, 1, 2, 3, 4]})
        uid = data["round"]["id"]
        self.assertEqual(self.room.presentation(uid, "begin")[0], 409)
        self.done()
        self.assertEqual([op for _,op,_ in self.calls], ["prepare", "r4_probe", "release"])
        self.assertEqual(self.calls[1][2], {"target": "lms", "profile": "read"})
        self.now = 8
        result = self.phone()
        self.assertIsNone(result["round"])
        self.assertEqual(result["result"]["transfer"]["bytes"], 240)
        self.assertEqual(result["result"]["telemetry"]["rule"]["state"], "unknown")
        self.assertEqual(self.room.presentation(uid, "finish")[0], 409)

    def test_existing_session_is_used_and_parallel_rounds_are_isolated(self):
        self.pool.request(self.tokens[0], "claim", {})
        rounds = [self.phone(i, "r4lms" if i%2 == 0 else "r4notas") for i in range(4)]
        self.assertEqual([r["position"] for r in rounds], [0, 0, 0, 1])
        self.done()
        self.now = 8
        a, b = self.phone(), self.phone(1)
        self.assertEqual(a["result"]["telemetry"]["dest"], "h5")
        self.assertEqual(b["result"]["telemetry"]["dest"], "h4")
        self.assertEqual(a["result"]["telemetry"]["origin"], "H1")
        self.assertNotEqual(a["result"]["telemetry"]["origin"], b["result"]["telemetry"]["origin"])
        self.assertEqual(self.pool.status(self.tokens[0])["host"], "H1")
        self.assertEqual(sum(op == "release" and h == "h1" for h,op,_ in self.calls), 0)
        frozen = copy.deepcopy(a["result"]["telemetry"])
        self.room.samples["defense"] = (time.time(), [])
        self.assertEqual(self.phone()["result"]["telemetry"], frozen)

    def test_closed_room_does_not_send_a_queued_query(self):
        with patch.object(m.threading, "Thread"):
            data = self.phone(case="r4lms")
        self.room.closed = True
        self.room._probe(self.room.active)
        self.assertFalse(any(op == "r4_probe" for _,op,_ in self.calls))
