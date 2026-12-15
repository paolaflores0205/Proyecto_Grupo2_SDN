"""Integración de las reproducciones R4 con el panel guiado. Solo datos locales."""
import unittest

import sala_movil as m


class GuidedArchiveTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.room = m.Room(m.LOCAL, m.load_cases(), lambda: self.now, guided=True)
        code = self.room.presenter()["code"]
        self.tokens = [self.room.request(m.LOCAL, "", "/movil/entrar", {"code": code})[1]["token"]
                       for _ in range(5)]

    def phone(self, idx, case=None):
        action, body = ("elegir", {"case": case}) if case else ("estado", {})
        status, data = self.room.request(m.LOCAL, self.tokens[idx], "/movil/" + action, body)
        self.assertEqual(status, 200)
        return data

    def guide(self, uid, action):
        self.assertEqual(self.room.presentation(uid, action)[0], 200)

    def test_independent_controls_and_reuse_of_second_slot(self):
        turns = [self.phone(i, case) for i, case in enumerate(m.ARCHIVE)]
        self.assertEqual([t["position"] for t in turns], [0, 0, 0, 1, 2])
        self.assertEqual(turns[-1]["eta"], 0)
        a, b, c = [t["round"]["id"] for t in turns[:3]]
        self.guide(a, "begin")
        self.guide(b, "begin")
        self.guide(b, "pause")
        self.now += m.STEP_SECONDS
        self.assertEqual(self.phone(0)["round"]["step"], 1)
        self.assertEqual(self.phone(1)["round"]["step"], 0)
        self.assertEqual(self.phone(2)["round"]["phase"], "preparation")
        for _ in range(turns[1]["round"]["steps"]):
            self.guide(b, "next")
        second = self.phone(1)["round"]
        self.assertEqual(second["phase"], "review")
        self.assertEqual(second["result"]["name"], self.room.records["r4v02"]["name"])
        self.assertIsNone(self.phone(0)["result"])
        self.guide(b, "finish")
        self.assertEqual(self.room.presentation(b, "pause")[0], 409)
        self.assertEqual(self.phone(1)["result"], second["result"])
        self.assertEqual(self.phone(3)["round"]["archive"], "R4-V04")
        self.assertEqual(self.phone(4)["position"], 1)
        self.assertEqual([r["id"] for r in self.room.presenter()["rounds"][:2]], [a, c])

    def test_first_exclusive_turn_has_priority(self):
        first = self.phone(0, "r4v01")["round"]
        self.assertEqual(self.phone(1, "r5")["position"], 1)
        self.assertEqual(self.phone(2, "r4v05")["position"], 2)
        self.guide(first["id"], "begin")
        self.now += first["steps"] * m.STEP_SECONDS
        self.assertEqual(self.room.presenter()["round"]["phase"], "review")
        self.assertIsNone(self.phone(1)["round"]["result"])
        self.guide(first["id"], "finish")
        self.assertEqual(self.phone(1)["round"]["case"], "r5")
        self.assertEqual(self.phone(2)["position"], 1)

    def test_same_archive_different_visitors(self):
        left = self.phone(0, "r4v03")["round"]
        right = self.phone(1, "r4v03")["round"]
        self.assertNotEqual(left["id"], right["id"])
        self.guide(right["id"], "begin")
        self.now += 36
        self.assertEqual(self.phone(1)["round"]["phase"], "review")
        self.assertEqual(self.phone(0)["round"], left)
        self.assertFalse(self.phone(1)["round"]["live"])
        self.assertEqual(self.room.presenter()["played"], 0)
