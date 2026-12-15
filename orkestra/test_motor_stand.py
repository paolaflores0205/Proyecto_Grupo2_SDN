import unittest
from unittest.mock import patch
from threading import Event
from motor_stand import Engine, read_engine


class EngineTests(unittest.TestCase):
    @patch('motor_stand.subprocess.check_output')
    def test_expired_and_zero(self, read):
        read.return_value = b'{"at":100,"now":113}'
        self.assertIsNone(read_engine())
        read.return_value = b'{"at":100,"now":101,"h5":{"risk_score":0}}'
        self.assertEqual(read_engine()['h5']['risk_score'], 0)

    def test_single_reader(self):
        started, release = Event(), Event()
        calls = []
        def sample():
            calls.append(True)
            started.set()
            release.wait(2)
            return None
        engine = Engine(sample)
        try:
            engine.current()
            self.assertTrue(started.wait(1))
            for _ in range(30):
                self.assertIsNone(engine.current())
            self.assertEqual(len(calls), 1)
        finally:
            release.set()
