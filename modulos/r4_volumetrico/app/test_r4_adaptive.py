#!/usr/bin/env python3
"""Pruebas unitarias de Fase 1 para r4_adaptive.py (EWMA + BPP + FSM con histéresis)."""
import unittest

from r4_adaptive import (
    ClientMitigationFSM,
    DecisionAction,
    EWMABaseline,
    MitigationState,
    TrafficProfile,
    analyze_bpp,
    compute_risk_score,
)


class TestBPPAnalysis(unittest.TestCase):
    def test_idle_zero_packets(self):
        res = analyze_bpp(0, 0, pps=0.0)
        self.assertEqual(res.profile, TrafficProfile.IDLE)
        self.assertEqual(res.bytes_per_pkt, 0.0)

    def test_small_packet_flood_64b(self):
        # 64 B/pkt a 2000 pps -> flood de paquetes pequeños
        res = analyze_bpp(64 * 2000, 2000, pps=2000.0)
        self.assertEqual(res.profile, TrafficProfile.SMALL_PACKET_FLOOD)
        self.assertEqual(res.bytes_per_pkt, 64.0)

    def test_bulk_large_packet_https(self):
        # 1350 B/pkt -> transferencia legítima pesada (LMS / video)
        res = analyze_bpp(1350 * 1000, 1000, pps=1000.0)
        self.assertEqual(res.profile, TrafficProfile.BULK_LARGE_PACKET)
        self.assertEqual(res.bytes_per_pkt, 1350.0)

    def test_mixed_traffic(self):
        res = analyze_bpp(400 * 300, 300, pps=300.0)
        self.assertEqual(res.profile, TrafficProfile.MIXED)


class TestEWMABaseline(unittest.TestCase):
    def test_gradual_peak_hour_adapts_without_false_positive(self):
        ewma = EWMABaseline(alpha=0.25, warmup_samples=5, floor_mbps=6.0, hard_mbps_cap=16.0)
        # Subida gradual de hora pico: 2 -> 4 -> 6 -> 8 -> 10 -> 11 -> 12 Mb/s
        for val in [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]:
            ev = ewma.evaluate(float(val), float(val * 90))
            self.assertFalse(ev["over_hard_mbps"])
            ewma.update(float(val), float(val * 90), allow_learn=True)
        # Al final de la subida gradual, un 12.5 Mb/s estable NO debe disparar anomalía
        ev_peak = ewma.evaluate(12.5, 1100.0)
        self.assertFalse(ev_peak["over_dyn_mbps"])
        self.assertFalse(ev_peak["over_hard_mbps"])

    def test_anti_poisoning_during_attack(self):
        ewma = EWMABaseline(alpha=0.20, warmup_samples=5, floor_mbps=6.0, hard_mbps_cap=16.0)
        for _ in range(8):
            ewma.update(2.0, 200.0, allow_learn=True)
        mu_before = ewma.mu_mbps
        # Simulamos 10 muestras de ataque que NO deben contaminar la línea base
        for _ in range(10):
            ev = ewma.evaluate(25.0, 2500.0)
            self.assertTrue(ev["over_dyn_mbps"])
            self.assertTrue(ev["over_hard_mbps"])
            ewma.update(25.0, 2500.0, allow_learn=False)
        self.assertAlmostEqual(ewma.mu_mbps, mu_before, places=6)


class TestRiskScoreAndFSM(unittest.TestCase):
    def _warm_ewma(self):
        ewma = EWMABaseline(alpha=0.20, warmup_samples=5, floor_mbps=6.0, hard_mbps_cap=16.0)
        for _ in range(8):
            ewma.update(2.0, 200.0, allow_learn=True)
        return ewma

    def test_bulk_https_docente_prefers_meter_over_drop(self):
        ewma = self._warm_ewma()
        ev = ewma.evaluate(18.0, 1200.0)  # > 16 Mb/s pero < 1500 pps
        bpp = analyze_bpp(1350 * 1200, 1200, pps=1200.0)
        assessment = compute_risk_score(mbps=18.0, pps=1200.0, ewma_eval=ev, bpp=bpp, role="docente", ids_alert=False)
        self.assertEqual(assessment.recommended_action, DecisionAction.METER)
        self.assertLess(assessment.risk_score, 75)
        self.assertGreaterEqual(assessment.risk_score, 40)

    def test_small_packet_flood_triggers_drop(self):
        ewma = self._warm_ewma()
        ev = ewma.evaluate(2.0, 2300.0)  # < 16 Mb/s pero > 1500 pps
        bpp = analyze_bpp(64 * 2300, 2300, pps=2300.0)
        assessment = compute_risk_score(mbps=2.0, pps=2300.0, ewma_eval=ev, bpp=bpp, role=None, ids_alert=False)
        self.assertEqual(assessment.recommended_action, DecisionAction.DROP)
        self.assertGreaterEqual(assessment.risk_score, 75)

    def test_fsm_hysteresis_no_oscillation_meter_to_normal(self):
        ewma = self._warm_ewma()
        fsm = ClientMitigationFSM(enter_windows=3, calm_windows=5)
        bulk_ev = ewma.evaluate(18.0, 1200.0)
        bulk_bpp = analyze_bpp(1350 * 1200, 1200, pps=1200.0)
        meter_assess = compute_risk_score(mbps=18.0, pps=1200.0, ewma_eval=bulk_ev, bpp=bulk_bpp, role="docente")
        calm_ev = ewma.evaluate(1.0, 100.0)
        calm_bpp = analyze_bpp(1000 * 100, 100, pps=100.0)
        calm_assess = compute_risk_score(mbps=1.0, pps=100.0, ewma_eval=calm_ev, bpp=calm_bpp, role="docente")

        # 2 muestras no bastan para entrar a METERED
        self.assertEqual(fsm.step("192.168.10.2", "192.168.10.101", meter_assess, 1.0).new_state, MitigationState.NORMAL)
        self.assertEqual(fsm.step("192.168.10.2", "192.168.10.101", meter_assess, 2.0).new_state, MitigationState.NORMAL)
        # 3ra muestra -> METERED
        tr3 = fsm.step("192.168.10.2", "192.168.10.101", meter_assess, 3.0)
        self.assertEqual(tr3.new_state, MitigationState.METERED)
        self.assertTrue(tr3.changed)

        # 4 muestras en calma NO lo sacan de METERED (histéresis de 5 s evita parpadeo)
        for t in (4.0, 5.0, 6.0, 7.0):
            self.assertEqual(fsm.step("192.168.10.2", "192.168.10.101", calm_assess, t).new_state, MitigationState.METERED)
        # 5ta muestra en calma -> regresa a NORMAL
        tr_back = fsm.step("192.168.10.2", "192.168.10.101", calm_assess, 8.0)
        self.assertEqual(tr_back.new_state, MitigationState.NORMAL)
        self.assertTrue(tr_back.changed)

    def test_fsm_never_downgrades_dropped_early_and_escalates_recidivism(self):
        ewma = self._warm_ewma()
        fsm = ClientMitigationFSM(enter_windows=3, calm_windows=5, base_timeout_s=30, escalated_timeout_s=120, recidivism_window_s=180)
        flood_ev = ewma.evaluate(2.0, 2300.0)
        flood_bpp = analyze_bpp(64 * 2300, 2300, pps=2300.0)
        drop_assess = compute_risk_score(mbps=2.0, pps=2300.0, ewma_eval=flood_ev, bpp=flood_bpp)
        calm_ev = ewma.evaluate(0.5, 50.0)
        calm_bpp = analyze_bpp(1000 * 50, 50, pps=50.0)
        calm_assess = compute_risk_score(mbps=0.5, pps=50.0, ewma_eval=calm_ev, bpp=calm_bpp)

        # 3 muestras -> DROPPED por 30 s (no escalado)
        for t in (10.0, 11.0):
            fsm.step("192.168.10.2", "192.168.10.101", drop_assess, t)
        tr_drop = fsm.step("192.168.10.2", "192.168.10.101", drop_assess, 12.0)
        self.assertEqual(tr_drop.new_state, MitigationState.DROPPED)
        self.assertEqual(tr_drop.timeout_s, 30)
        self.assertFalse(tr_drop.escalated)

        # Durante los 30 s, aunque haya calma, NO baja antes de tiempo
        self.assertEqual(fsm.step("192.168.10.2", "192.168.10.101", calm_assess, 25.0).new_state, MitigationState.DROPPED)

        # Tras vencer (t=45.0), regresa a NORMAL
        self.assertEqual(fsm.step("192.168.10.2", "192.168.10.101", calm_assess, 45.0).new_state, MitigationState.NORMAL)

        # Reincidencia dentro de 180 s -> escala a 120 s
        for t in (60.0, 61.0):
            fsm.step("192.168.10.2", "192.168.10.101", drop_assess, t)
        tr_esc = fsm.step("192.168.10.2", "192.168.10.101", drop_assess, 62.0)
        self.assertEqual(tr_esc.new_state, MitigationState.DROPPED)
        self.assertEqual(tr_esc.timeout_s, 120)
        self.assertTrue(tr_esc.escalated)

        # Desbloqueo manual DTI libera al instante
        cleared = fsm.manual_unblock("192.168.10.2")
        self.assertEqual(cleared, [("192.168.10.2", "192.168.10.101")])
        self.assertEqual(fsm.get_record("192.168.10.2", "192.168.10.101").state, MitigationState.NORMAL)

    def test_suricata_l7_alert_forces_drop_even_at_low_volume(self):
        ewma = self._warm_ewma()
        ev = ewma.evaluate(0.3, 40.0)  # L7 Slowloris: casi sin Mb/s ni pps
        bpp = analyze_bpp(200 * 40, 40, pps=40.0)
        # Con ids_alert=True + visitante o firma DoS -> al menos METER (50) o DROP si se suma otra señal
        a1 = compute_risk_score(mbps=0.3, pps=40.0, ewma_eval=ev, bpp=bpp, ids_alert=True)
        self.assertEqual(a1.recommended_action, DecisionAction.METER)
        a2 = compute_risk_score(mbps=8.0, pps=700.0, ewma_eval=ewma.evaluate(8.0, 700.0), bpp=bpp, ids_alert=True)
        self.assertEqual(a2.recommended_action, DecisionAction.DROP)


if __name__ == "__main__":
    unittest.main()
