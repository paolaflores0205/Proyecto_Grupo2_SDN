import unittest
from unittest.mock import patch
from wifi_exterior import Traffic


class PhoneRates(unittest.TestCase):
    @patch("wifi_exterior.time.monotonic", side_effect=[0, 2, 3, 4, 10])
    def test_directions_interval_and_disconnect(self, clock):
        meter = Traffic()
        self.assertEqual(meter.sample(True), [])
        meter.add(True, 1250000)
        meter.add(False, 1000)
        self.assertEqual(meter.sample(True)[0][1:], [625000, 500])
        self.assertEqual(meter.sample(False), [])
        self.assertEqual(meter.sample(True), [])
        self.assertEqual(meter.sample(True), [])
