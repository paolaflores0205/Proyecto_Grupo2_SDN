"""4.2 compute_rate: tasa entre dos lecturas (equivalente a R4-01 del enunciado)."""
import unittest

from medicion import COUNTER_MAX, compute_rate

from .helpers import SW2, sample


class ComputeRate(unittest.TestCase):
    def test_4_2_1_two_consecutive_readings(self):
        """4.2.1 Normal: 1 250 000 bytes en 10 s son 1 Mbit/s; los paquetes por segundo también salen exactos."""
        r = compute_rate(sample(rx=1_000, tx=0, rxp=10, txp=0, dur=100.0),
                         sample(rx=1_251_000, tx=500_000, rxp=1_010, txp=400, dur=110.0))
        self.assertEqual(r.status, "ok")
        self.assertEqual((r.interval_s, r.rx_bps, r.tx_bps, r.rx_pps, r.tx_pps), (10.0, 1_000_000.0, 400_000.0, 100.0, 40.0))
        self.assertEqual((r.rx_bytes, r.tx_bytes), (1_250_000, 500_000))

    def test_4_2_2_same_instant_does_not_divide_by_zero(self):
        """4.2.2 Límite: dos lecturas del mismo instante (o casi) no dan tasa ni lanzan excepción."""
        for dur1 in (100.0, 100.2):
            with self.subTest(intervalo=dur1 - 100.0):
                r = compute_rate(sample(rx=10, dur=100.0), sample(rx=99, dur=dur1))
                self.assertEqual((r.status, r.rx_bps, r.valid), ("mismo_instante", None, False))
        r = compute_rate(sample(rx=10, dur=None, at=5.0), sample(rx=99, dur=None, at=5.0))
        self.assertEqual(r.status, "mismo_instante")

    def test_4_2_3_counter_reset_never_negative(self):
        """4.2.3 Límite: si el puerto se recrea o el contador vuelve a cero, no hay tasa y nunca es negativa."""
        recreated = compute_rate(sample(rx=5_000_000, dur=500.0), sample(rx=1_000, dur=3.0))
        dropped = compute_rate(sample(rx=5_000_000, dur=500.0), sample(rx=1_000, dur=510.0))
        for r in (recreated, dropped):
            self.assertEqual((r.status, r.rx_bps, r.tx_bps), ("contador_reiniciado", None, None))

    def test_4_2_4_64_bit_wraparound(self):
        """4.2.4 Límite: un contador que pasa de 2^64-1 a 0 se corrige en lugar de darse por reiniciado."""
        r = compute_rate(sample(rx=COUNTER_MAX - 1_000, dur=10.0), sample(rx=4_000, dur=20.0))
        self.assertEqual((r.status, r.rx_bytes, r.rx_bps), ("desborde", 5_000, 4_000.0))
        self.assertTrue(r.valid)

    def test_4_2_5_readings_of_different_ports(self):
        """4.2.5 Inválido: lecturas de puertos o switches distintos no se mezclan."""
        self.assertEqual(compute_rate(sample(port="3"), sample(port="4", dur=110.0)).status, "puertos_distintos")
        self.assertEqual(compute_rate(sample(dpid=SW2), sample(dpid="00:00:00:00:00:00:00:05", dur=110.0)).status,
                         "puertos_distintos")

    def test_4_2_6_switch_clock_beats_local_clock(self):
        """4.2.6 Normal: el intervalo sale del reloj del switch, no de cuándo llegó la respuesta REST."""
        r = compute_rate(sample(rx=0, dur=100.0, at=0.0), sample(rx=8_000, dur=104.0, at=9.0))
        self.assertEqual((r.interval_s, r.rx_bps), (4.0, 16_000.0))


if __name__ == "__main__":
    unittest.main()
