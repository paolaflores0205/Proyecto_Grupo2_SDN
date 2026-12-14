"""Duración y caducidad de los bloqueos del perfil de exposición, sin red."""
import json
from pathlib import Path
import tempfile
import unittest

from r3 import avz12_policy
from r3_general import GeneralR3, utc
from r5 import SimulatedSwitch


class SwitchDePrueba(SimulatedSwitch):
    def track(self, rule):
        # El doble local conserva el estado entre instalación y limpieza.
        pass


class BloqueosExpo(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[3] / "config_ejemplos" / "r3_receiver.example.json"
        self.config = json.loads(path.read_text(encoding="utf-8"))

    def test_casos_del_receptor(self):
        self.assertEqual(len(self.config["policies"]), 4)
        for case in self.config["policies"].values():
            self.assertEqual(avz12_policy(case)["duration_seconds"], 60)

    def test_reincidente_conserva_un_minuto_por_bloqueo(self):
        now = 1_780_000_000
        with tempfile.TemporaryDirectory() as folder:
            module = GeneralR3(self.config["r3"], None, folder, clock=lambda: now,
                               backend=lambda key: SwitchDePrueba(clock=lambda: now))
            try:
                endpoint = next(iter(module.inventory.values()))
                switch = module.backends[endpoint.switch]
                for n in range(4):
                    verdict = {
                        "id_decision": f"caso-{n}-1", "id_incidente": f"caso-{n}",
                        "t_decision": utc(now), "src_ip": "192.168.10.1", "src_mac": endpoint.mac,
                        "dst_ip": "192.168.10.101", "amenaza": "prueba",
                    }
                    result = module._mitigate(verdict, endpoint, now, "6")
                    name = result["nombre_regla"]
                    self.assertEqual(result["vence_en"], utc(now + 60))
                    self.assertEqual(switch.observe(name)["hard_timeout"], "60")
                    now += 59
                    self.assertIsNotNone(switch.observe(name))
                    now += 1
                    self.assertIsNone(switch.observe(name))
                    module.cleanup()
                self.assertEqual(switch.install_calls, 4)
            finally:
                module.journal.db.close()
