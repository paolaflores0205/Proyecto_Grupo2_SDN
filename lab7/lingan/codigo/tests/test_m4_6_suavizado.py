"""4.6 Tasa directa (P0) frente a tasa suavizada con EWMA (P1): ráfagas y carga sostenida."""
import json
import math
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path

import medir_vnrt
from medicion import alpha_for, compare, ewma_series

from .helpers import INVENTORY, SW2, sample

MBIT = 1_000_000.0
UMBRAL = 0.5 * MBIT


def steps(values, dt=2.0):
    """(t, dt, P0) con lecturas cada dt segundos."""
    return [((i + 1) * dt, dt, v) for i, v in enumerate(values)]


class Ewma(unittest.TestCase):
    def test_4_6_1_alpha_depends_on_interval(self):
        """4.6.1 Normal: alpha = 1 - e^(-dt/tau); dt=2 s y tau=10 s dan 0,1813; sin intervalo, 0."""
        self.assertAlmostEqual(alpha_for(2, 10), 1 - math.exp(-0.2), places=12)
        self.assertAlmostEqual(alpha_for(2, 10), 0.1813, places=4)
        self.assertEqual(alpha_for(0, 10), 0.0)
        for bad in (0, -5, float("nan")):
            with self.assertRaises(ValueError):
                alpha_for(2, bad)
        with self.assertRaises(ValueError):
            ewma_series(steps([1.0]), tau=0)

    def test_4_6_2_burst_is_damped(self):
        """4.6.2 Límite: una ráfaga de un intervalo supera el umbral en P0 pero no en P1."""
        points = ewma_series(steps([0, 0, 0, MBIT, 0, 0, 0, 0]), tau=10)
        c = compare(points, UMBRAL)
        self.assertEqual((c.alerta_p0, c.alerta_p1, c.sobre_umbral_p0), (True, False, 1))
        self.assertAlmostEqual(c.pico_p1, alpha_for(2, 10) * MBIT, places=6)
        self.assertAlmostEqual(c.atenuacion, 0.1813, places=4)

    def test_4_6_3_sustained_load_is_followed(self):
        """4.6.3 Normal: con carga sostenida P1 también cruza el umbral, 6 s después que P0, y llega al 95 %."""
        points = ewma_series(steps([0] + [MBIT] * 15), tau=10)
        c = compare(points, UMBRAL)
        self.assertTrue(c.alerta_p0 and c.alerta_p1)
        self.assertEqual((c.primer_cruce_p0, c.primer_cruce_p1, c.retraso_p1), (4.0, 10.0, 6.0))
        self.assertGreater(c.p1_final / MBIT, 0.95)     # 15 intervalos de 2 s = 3 tau

    def test_4_6_4_quiet_traffic_never_alerts(self):
        """4.6.4 Normal: tráfico de fondo bajo no supera el umbral ni en P0 ni en P1."""
        c = compare(ewma_series(steps([150, 187, 90, 120, 160]), tau=10), UMBRAL)
        self.assertEqual((c.alerta_p0, c.alerta_p1, c.pico_p0), (False, False, 187))

    def test_4_6_5_missing_samples_keep_last_value(self):
        """4.6.5 Contingencia: un intervalo sin tasa (None, negativo o NaN) conserva P1 y se cuenta como sin_dato."""
        points = ewma_series(steps([MBIT, None, -1, float("nan"), MBIT]), tau=10)
        self.assertEqual([p.status for p in points], ["ok", "sin_dato", "sin_dato", "sin_dato", "ok"])
        self.assertEqual({p.p1 for p in points}, {MBIT})
        c = compare(points, UMBRAL)
        self.assertEqual((c.muestras, c.sin_dato), (5, 3))
        self.assertEqual(ewma_series(steps([None, None]), tau=10)[-1].p1, None)
        empty = compare([], UMBRAL)
        self.assertEqual((empty.pico_p0, empty.atenuacion, empty.retraso_p1), (None, None, None))

    def test_4_6_6_irregular_intervals(self):
        """4.6.6 Límite: dos lecturas de 1 s y 3 s equivalen a una de 4 s; el reloj real no deforma P1."""
        two = ewma_series([(1, 1, 0.0), (2, 1, MBIT), (5, 3, MBIT)], tau=10)[-1].p1
        one = ewma_series([(1, 1, 0.0), (5, 4, MBIT)], tau=10)[-1].p1
        self.assertAlmostEqual(two, one, places=6)
        self.assertEqual(ewma_series(steps([MBIT]), tau=10, initial=0.0)[-1].p1, alpha_for(2, 10) * MBIT)

    def test_4_6_7_series_from_switch_readings(self):
        """4.6.7 Integración simulada: lecturas sucesivas de sw2 dan P0 y P1 de h1, y la comparación por ventanas."""
        received = [0, 0, 250_000, 500_000, 750_000]     # bytes que sw2 p3 entregó a h1, acumulados
        snaps = [{"leido_en": f"t{i}", "errores": {}, "rechazados": [],
                  "muestras": [asdict(sample(SW2, "3", rx=0, tx=received[i], dur=100.0 + 2 * i, at=2.0 * i))]}
                 for i in range(5)]
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "inv.json"
            inv.write_text(json.dumps(INVENTORY), encoding="utf-8")
            points = medir_vnrt.series_from_snapshots(snaps, [0, 2, 4, 6, 8], str(inv), "h1", "recibe", 10)
        self.assertEqual([p.p0 for p in points], [0.0, MBIT, MBIT, MBIT])
        self.assertEqual([p.t for p in points], [2, 4, 6, 8])
        series = {"tau_s": 10, "host": "h1", "sentido": "recibe",
                  "puntos": [{"t": p.t, "dt": p.dt, "p0_bps": p.p0, "p1_bps": p.p1, "estado": p.status}
                             for p in points]}
        out = medir_vnrt.compare_windows(series, UMBRAL, [("carga", 3, 8), ("antes", 0, 2)])
        self.assertTrue(out["ventanas"]["carga"]["alerta_p0"])
        self.assertFalse(out["ventanas"]["carga"]["alerta_p1"])   # 3 intervalos no bastan con tau = 10 s
        self.assertEqual(out["ventanas"]["antes"]["muestras"], 1)
        self.assertEqual(medir_vnrt._window("rafaga:20:58"), ("rafaga", 20.0, 58.0))
        self.assertIsNone(medir_vnrt.host_rate({"hosts": {}}, "h1", "recibe"))


if __name__ == "__main__":
    unittest.main()
