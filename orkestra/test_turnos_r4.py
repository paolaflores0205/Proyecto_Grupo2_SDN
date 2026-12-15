"""Pruebas de sala sin laboratorio ni tráfico externo."""
import unittest
from concurrent.futures import ThreadPoolExecutor

import sala_movil as m


class Turnos(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.room = m.Room(m.DEFAULT_HOTSPOT, m.load_cases(), lambda: self.now)
        self.code = self.room.presenter()["code"]
        self.tokens = {}

    def send(self, i, action="estado", **data):
        ip = f"192.0.2.{i+1}"
        if i not in self.tokens:
            self.tokens[i] = self.room.request(ip, "", "/movil/entrar", {"code": self.code})[1]["token"]
        status, payload = self.room.request(ip, self.tokens[i], "/movil/"+action, data)
        self.assertEqual(status, 200)
        return payload

    def test_parallel_and_queue(self):
        # Solo los casos R4 que siguen siendo reproduccion corren en paralelo;
        # r4meter y r4 son ataques reales en serie (CASE_ACTIONS).
        cases = [k for k in m.CASES if k.startswith("r4") and k not in m.CASE_ACTIONS]
        self.assertEqual(len(cases), 3)
        self.room.set_live(True)
        with ThreadPoolExecutor(12) as pool:
            replies = list(pool.map(lambda i: self.send(i, "elegir", case=cases[i%len(cases)]), range(30)))
        self.assertEqual(sorted(r["position"] for r in replies), [0]*3+list(range(1,28)))
        self.assertIsNone(self.room.claim_launch())
        for tick in range(10):
            self.now = tick*m.REPLAY_TTL
            for i in range(30):
                result = self.send(i)
                if result["state"] == "play":
                    self.assertEqual(result["round"]["case"], cases[i%len(cases)])
                    self.assertFalse(result["round"]["live"])
            self.assertEqual(len(self.room.presenter()["rounds"]), 3)
        self.now += m.REPLAY_TTL
        self.assertEqual(self.room.presenter()["played"], 30)

    def test_fairness_and_cancel(self):
        self.send(0, "elegir", case="r4mix")
        self.now = 8
        self.send(1, "elegir", case="r4normal")
        self.assertGreater(self.send(0)["round"]["step"], self.send(1)["round"]["step"])
        self.assertEqual(self.send(2, "elegir", case="r5")["position"], 1)
        self.assertEqual(self.send(3, "elegir", case="r4repeat")["eta"], 2*m.REPLAY_TTL)
        self.send(2, "cancelar")
        self.assertEqual(self.send(3)["state"], "play")
        self.assertEqual(self.send(4, "elegir", case="r4")["eta"], m.REPLAY_TTL-8)
        self.now = m.REPLAY_TTL
        self.assertEqual(self.send(4)["state"], "play")

    def real_room(self):
        import time
        self.calls = []
        def transport(host, lease, action, **kw):
            self.calls.append((host, action, kw))
            if action == "r4_probe":
                return {"requests": [{"http_code": 200, "bytes": 128, "elapsed_ms": 47}],
                        "elapsed_ms": 47, "html": "privado"}
            return {}
        self.room.browsers = m.Browsers(transport)
        self.room = m.Room(m.DEFAULT_HOTSPOT, m.load_cases(), lambda: self.now, self.room.browsers)
        self.code = self.room.presenter()["code"]
        self.room.samples["defense"] = (time.time(), [["h1","h5","meter",30]])

    def wait_done(self):
        import time
        for _ in range(200):
            with self.room.lock:
                if all(t.finished is not None for t in self.room.running):
                    return
            time.sleep(.01)
        self.fail("Faltan resultados")

    def test_real_queue(self):
        self.real_room()
        for i in range(4):
            reply = self.send(i, "elegir", case="r4lms")
        self.assertEqual(reply["position"], 1)
        self.wait_done()
        self.assertEqual(sum(a=="r4_probe" for _,a,_ in self.calls), 3)
        self.assertEqual(sum(a=="release" for _,a,_ in self.calls), 3)
        self.now = m.REPLAY_TTL
        self.assertEqual(self.send(3)["state"], "play")
        self.wait_done()
        self.assertEqual(sum(a=="r4_probe" for _,a,_ in self.calls), 4)
        self.assertNotIn("privado", str(self.send(0)))
        self.assertIn("HTTP 200", self.send(0)["result"]["reaction"])

    def test_preserve_login_and_filter(self):
        self.real_room()
        self.send(0)
        self.room.browsers.request(self.tokens[0],"claim",{})
        self.send(0,"elegir",case="r4lms")
        self.wait_done()
        self.assertIn("METER",self.send(0)["round"]["detail"])
        self.assertEqual([a for _,a,_ in self.calls],["prepare","r4_probe"])
        self.assertEqual(self.send(0)["browser"]["host"],"H1")
        self.assertEqual(self.room.request("192.0.2.1",self.tokens[0],"/movil/elegir",{"case":"r4mix"})[0],400)

    def test_all_busy(self):
        self.real_room()
        for i in range(3):
            self.room.browsers.request(str(i),"claim",{})
        self.assertEqual(self.send(0,"elegir",case="r4notas")["position"],1)
        self.room.browsers.request("1","release",{})
        self.assertEqual(self.send(0)["state"],"play")
        self.wait_done()
        self.assertEqual(self.send(0)["round"]["origin"],"H2")
        self.assertNotIn("METER",self.send(0)["round"]["detail"])

    def test_event_window(self):
        import time
        self.real_room()
        t = m.Ticket("r4lms", ("a",), origin="H1", query_at=time.time()-7,
                     query_end=time.time()-5, prior="METER")
        now = int(time.time())
        self.room.ingest_detector({"at":time.time(), "history":[
            [now-9,"mitigate","h1","h5",True,False],
            [now-4,"mitigate","h2","h5",True,False],
            [now-4,"mitigate","h1","h4",True,False],
            [now,"mitigate","h1","h5",True,False]]})
        text = self.room._observation(t)
        self.assertIn("antes: METER", text)
        self.assertIn("Sin evento nuevo", text)
        self.assertNotIn("DROP", text)
        self.room.ingest_detector({"at":time.time(),"history":[
            [now-5,"detect","h1","h5",False,True],
            [now-4,"mitigate","h1","h5",False,True]]})
        text = self.room._observation(t)
        self.assertIn("detección", text)
        self.assertIn("DROP sin confirmar", text)

    def test_delayed_result(self):
        import time
        self.real_room()
        self.send(0,"elegir",case="r4lms")
        self.wait_done()
        ticket = self.room.active
        ticket.query_at = time.time()-3
        host = ticket.origin.lower()
        self.room.ingest_detector({"at":time.time(), "history":[
            [int(time.time())-1,"meter",host,"h5",True,False]]})
        self.now = m.REPLAY_TTL
        self.assertIn("METER verificado", self.send(0)["result"]["outcome"])

    def test_archive_independent_from_vnrt(self):
        self.real_room()
        self.room.set_live(True)
        for i,key in enumerate(m.ARCHIVE):
            reply = self.send(i, "elegir", case=key)
            self.assertEqual(reply["position"],max(0,i-2))
        self.now = 8
        for i,action in enumerate(("METER","DROP","DROP")):
            r = self.send(i)["round"]
            self.assertIn(action, r["title"])
            self.assertFalse(r["live"])
            self.assertFalse(r.get("probe"))
        self.assertIsNone(self.room.claim_launch())
        self.now = m.REPLAY_TTL
        self.assertEqual(self.send(3)["round"]["archive"], "R4-V04")
        self.assertEqual(self.send(4)["round"]["archive"], "R4-V05")
        self.assertEqual(self.calls, [])
