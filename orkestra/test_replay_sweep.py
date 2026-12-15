"""Regresión del barrido ilustrativo, sin tráfico al laboratorio."""
import json
import subprocess
import unittest
from pathlib import Path


class SweepReplayTests(unittest.TestCase):
    def test_one_origin_multiple_destinations_and_outgoing_direction(self):
        source = Path(__file__).with_name("lab.html").read_text(encoding="utf8")
        function = "function replayPath(){" + source.split("function replayPath(){", 1)[1].split("\nfunction drawReplay", 1)[0]
        driver = """
const recordedCases = {r3sweep:{steps:[{}, {action:'drop'}]},
                       r3group:{steps:[{}, {action:'drop'}]}};
let replaying=true,replayCase='r3sweep',replayStep=0;
""" + function + """
const sweep=replayPath();
replayStep=1;const blocked=replayPath();
replayCase='r3group';replayStep=0;const group=replayPath();
console.log(JSON.stringify({
 sources:sweep.sources,targets:sweep.targets,reverse:sweep.reverse,
 edges:[...sweep.paths.keys()],blocked:[...blocked.paths.keys()],
 groupSources:group.sources,groupTargets:group.targets,groupEdges:[...group.paths.keys()]
}));
"""
        result = subprocess.run(["node"], input=driver.encode("utf8"),
                                capture_output=True, check=True, timeout=10)
        data = json.loads(result.stdout)
        self.assertEqual(data["sources"], ["h3"])
        self.assertEqual(data["targets"], ["h1", "h2", "h4", "h5"])
        self.assertEqual(data["reverse"], ["2.3", "2.4"])
        self.assertTrue(set(["2.3", "2.4", "3.3", "3.4"]).issubset(data["edges"]))
        self.assertEqual(data["blocked"], ["2.5"])
        self.assertEqual(data["groupSources"], ["h2", "h3"])
        self.assertEqual(data["groupTargets"], ["app"])
        self.assertTrue({"2.4", "2.5", "2.1", "1.3", "5.4"}.issubset(data["groupEdges"]))
        self.assertNotIn("3.4", data["groupEdges"])
