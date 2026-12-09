"""4.3 aggregate: tráfico por host sin contar dos veces el mismo paquete."""
import unittest

from medicion import InventoryError, aggregate, compute_rate, load_inventory

from .helpers import INVENTORY, SW1, SW2, SW5, sample


def rate(dpid, port, rx, tx, dur1=110.0):
    return compute_rate(sample(dpid, port, 0, 0, 0, 0, 100.0), sample(dpid, port, rx, tx, rx // 1000, tx // 1000, dur1))


class Aggregate(unittest.TestCase):
    def setUp(self):
        self.inv = load_inventory(INVENTORY)

    def test_4_3_1_edge_ports_give_traffic_per_host(self):
        """4.3.1 Normal: en el puerto de borde, lo que entra al switch es lo que envía el host y lo que sale, lo que recibe."""
        agg = aggregate([rate(SW2, "3", 100_000, 2_000_000), rate(SW2, "4", 0, 0), rate(SW5, "4", 2_000_000, 100_000)],
                        self.inv)
        h1 = agg.hosts["h1"]
        self.assertEqual((h1.sends_bytes, h1.receives_bytes, h1.sends_bps, h1.receives_bps),
                         (100_000, 2_000_000, 80_000.0, 1_600_000.0))
        self.assertTrue(agg.complete)

    def test_4_3_2_transit_traffic_counted_once(self):
        """4.3.2 Normal: h1 -> app cruza sw2, sw1 y sw5; entra a la red una vez aunque la suma ingenua lo cuente 3 veces."""
        mb = 1_000_000
        rates = [rate(SW2, "3", mb, 0), rate(SW2, "1", 0, mb),      # entra por h1, sale hacia sw1
                 rate(SW1, "1", mb, 0), rate(SW1, "3", 0, mb),      # cruza sw1
                 rate(SW5, "1", mb, 0), rate(SW5, "4", 0, mb),      # cruza sw5 y llega a app
                 rate(SW2, "6", 0, 3 * mb), rate(SW5, "6", 0, 3 * mb),  # copias hacia el IDS
                 rate(SW2, "4", 0, 0)]
        agg = aggregate(rates, self.inv)
        self.assertEqual(agg.ingress_bytes, mb)
        self.assertEqual(agg.naive_rx_bytes, 3 * mb)
        self.assertEqual(agg.double_count_factor, 3.0)
        self.assertEqual((agg.hosts["h1"].sends_bytes, agg.hosts["app"].receives_bytes), (mb, mb))

    def test_4_3_3_trunk_mirror_and_unknown_ports_are_reported(self):
        """4.3.3 Límite: troncales, espejos y puertos que no están en el inventario no se suman a ningún host."""
        agg = aggregate([rate(SW2, "1", 5, 5), rate(SW2, "6", 0, 9), rate(SW2, "9", 7, 7)], self.inv)
        self.assertEqual(sorted(r for _, _, r in agg.ignored), ["desconocido", "espejo", "troncal"])
        self.assertEqual(agg.ingress_bytes, 0)

    def test_4_3_4_invalid_rate_marks_result_incomplete(self):
        """4.3.4 Límite: un puerto de borde sin tasa válida (reinicio) o sin lectura deja el total como incompleto."""
        reset = compute_rate(sample(SW2, "3", 9_000, 0, dur=500.0), sample(SW2, "3", 10, 0, dur=2.0))
        agg = aggregate([reset, rate(SW5, "4", 1_000, 0)], self.inv)
        self.assertFalse(agg.complete)
        self.assertEqual((agg.hosts["h1"].status, agg.hosts["h1"].sends_bps), ("contador_reiniciado", None))
        self.assertEqual(agg.hosts["h2"].status, "sin_lectura")
        self.assertEqual(agg.ingress_bytes, 1_000)

    def test_4_3_5_inconsistent_inventory_is_rejected(self):
        """4.3.5 Inválido: un inventario vacío, con un host en dos puertos o un puerto con dos roles no se acepta."""
        bad = [{}, {"switches": {}},
               {"switches": {SW2: {"borde": {"3": "h1", "4": "h1"}}}},
               {"switches": {SW2: {"borde": {"3": "h1"}, "troncal": ["3"]}}}]
        for raw in bad:
            with self.subTest(raw=raw):
                with self.assertRaises(InventoryError):
                    load_inventory(raw)


if __name__ == "__main__":
    unittest.main()
