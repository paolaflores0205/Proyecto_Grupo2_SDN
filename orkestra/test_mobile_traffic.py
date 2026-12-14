import unittest
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from navegador_movil import Browsers
import orkestra_lab_runner as runner


class MobileTraffic(unittest.TestCase):
    def test_only_recent_rates_and_mobile_hosts(self):
        seats = Browsers()
        seats.seats[0].phase = "desktop"
        seats.seats[1].owner = "private"
        seats.seats[1].phase = "active"
        with TemporaryDirectory() as root, patch.object(runner.EXPO,"browsers",seats), patch.object(
            runner.tempfile,"gettempdir",return_value=root
        ), patch.object(runner.time,"time",return_value=100):
            f = Path(root)/"sdn-stand"/"trafico-tls.json"
            f.parent.mkdir()
            for rows in ([[90,10,20]], [[99,-1,0]], [[99,2,"x"]], []):
                f.write_text(json.dumps(rows))
                self.assertEqual(runner.mobile_traffic(),{"tls":[],"seats":["h2"]})
            f.write_text("[[99,625000,0]]")
            self.assertEqual(runner.mobile_traffic(),{"tls":[[99,625000,0]],"seats":["h2"]})
