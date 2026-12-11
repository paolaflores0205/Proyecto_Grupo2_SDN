#!/usr/bin/env python3
"""Fase 1 — Motor adaptativo para R4 v2 (EWMA + BPP + Máquina de Estados con Histéresis).

Diseño desacoplado de Floodlight (100 % puro Python / stdlib) para garantizar:
1. Un solo motor de decisión (risk_score 0..100 + acción única: NONE | METER | DROP).
2. Línea base adaptativa EWMA resistente a envenenamiento (no aprende durante ataques).
3. Clasificación por tamaño promedio de paquete (BPP = delta_bytes / delta_pkts) para
   diferenciar subidas legítimas pesadas (~1200-1450 B/pkt) de floods de paquetes pequeños (~64 B/pkt).
4. Máquina de estados determinista (NORMAL -> METERED -> DROPPED) con histéresis de
   entrada (3 ventanas) y salida (5 ventanas en calma) para evitar oscilación.
5. Interfaz lista para conectar Fase 2 (rol R1/R2 + OpenFlow 1.3 Meters) y Fase 3 (Suricata L7).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import math
from typing import Dict, List, Optional, Tuple


class TrafficProfile(str, Enum):
    IDLE = "idle"
    SMALL_PACKET_FLOOD = "small_packet_flood"
    MIXED = "mixed"
    BULK_LARGE_PACKET = "bulk_large_packet"


class MitigationState(str, Enum):
    NORMAL = "NORMAL"
    METERED = "METERED"
    DROPPED = "DROPPED"


class DecisionAction(str, Enum):
    NONE = "NONE"
    METER = "METER"
    DROP = "DROP"


class AttackFamily(str, Enum):
    """Taxonomía calibrada con perfiles de referencia CIC-DDoS2019 + Suricata L7."""

    BENIGN = "benign"
    LEGIT_BULK_TRANSFER = "legit_bulk_transfer"
    UDP_FLOOD = "cic_udp_flood"
    SYN_FLOOD = "cic_syn_flood"
    AMPLIFICATION_DRDOS = "cic_amplification_drdos"
    HTTP_L7_DOS = "suricata_http_l7_dos"
    MIXED_VOLUMETRIC = "mixed_volumetric"


AMPLIFICATION_PORTS = frozenset({53, 123, 1900, 389, 11211, 19, 161})


def classify_cic_ddos2019(
    *,
    bpp: BPPAnalysis,
    pps: float,
    mbps: float,
    ip_proto: int = 0,
    dst_port: int = 0,
    ids_alert: bool = False,
) -> AttackFamily:
    """Clasifica la familia de tráfico usando umbrales calibrados de CIC-DDoS2019."""
    if ids_alert:
        return AttackFamily.HTTP_L7_DOS
    if ip_proto == 17 and dst_port in AMPLIFICATION_PORTS and mbps >= 8.0:
        return AttackFamily.AMPLIFICATION_DRDOS
    if bpp.profile == TrafficProfile.SMALL_PACKET_FLOOD:
        if ip_proto == 6:
            return AttackFamily.SYN_FLOOD
        return AttackFamily.UDP_FLOOD
    if bpp.profile == TrafficProfile.BULK_LARGE_PACKET and pps < 2500.0:
        return AttackFamily.LEGIT_BULK_TRANSFER
    if mbps >= 8.0 or pps >= 800.0:
        return AttackFamily.MIXED_VOLUMETRIC
    return AttackFamily.BENIGN


@dataclass(frozen=True)
class BPPAnalysis:
    bytes_per_pkt: float
    profile: TrafficProfile
    delta_bytes: int
    delta_pkts: int


def analyze_bpp(
    delta_bytes: int,
    delta_pkts: int,
    *,
    pps: float = 0.0,
    small_pkt_max_bytes: float = 150.0,
    small_pkt_min_pps: float = 800.0,
    bulk_min_bytes: float = 800.0,
) -> BPPAnalysis:
    """Clasifica el patrón del tráfico según bytes promedio por paquete (BPP)."""
    if delta_pkts <= 0 or delta_bytes <= 0:
        return BPPAnalysis(0.0, TrafficProfile.IDLE, max(0, int(delta_bytes)), max(0, int(delta_pkts)))
    bpp = float(delta_bytes) / float(delta_pkts)
    if bpp <= small_pkt_max_bytes and pps >= small_pkt_min_pps:
        profile = TrafficProfile.SMALL_PACKET_FLOOD
    elif bpp >= bulk_min_bytes:
        profile = TrafficProfile.BULK_LARGE_PACKET
    else:
        profile = TrafficProfile.MIXED
    return BPPAnalysis(round(bpp, 2), profile, int(delta_bytes), int(delta_pkts))


class EWMABaseline:
    """Línea base adaptativa (media y desviación estándar exponencial) anti-envenenamiento."""

    def __init__(
        self,
        *,
        alpha: float = 0.20,
        k_sigma: float = 3.0,
        warmup_samples: int = 5,
        floor_mbps: float = 6.0,
        hard_mbps_cap: float = 16.0,
        floor_pps: float = 600.0,
        hard_pps_cap: float = 1500.0,
        min_std_mbps: float = 1.5,
        min_std_pps: float = 150.0,
    ) -> None:
        if not (0.0 < alpha < 1.0):
            raise ValueError("alpha debe estar en (0, 1)")
        self.alpha = float(alpha)
        self.k_sigma = float(k_sigma)
        self.warmup_samples = int(warmup_samples)
        self.floor_mbps = float(floor_mbps)
        self.hard_mbps_cap = float(hard_mbps_cap)
        self.floor_pps = float(floor_pps)
        self.hard_pps_cap = float(hard_pps_cap)
        self.min_std_mbps = float(min_std_mbps)
        self.min_std_pps = float(min_std_pps)

        self.samples: int = 0
        self.mu_mbps: float = 0.0
        self.var_mbps: float = 0.0
        self.mu_pps: float = 0.0
        self.var_pps: float = 0.0

    @property
    def std_mbps(self) -> float:
        return max(self.min_std_mbps, math.sqrt(max(0.0, self.var_mbps)))

    @property
    def std_pps(self) -> float:
        return max(self.min_std_pps, math.sqrt(max(0.0, self.var_pps)))

    def dynamic_thresholds(self) -> Tuple[float, float]:
        """Devuelve (mbps_thr, pps_thr) acotados entre [floor, hard_cap]."""
        if self.samples < self.warmup_samples:
            return self.hard_mbps_cap, self.hard_pps_cap
        dyn_mbps = self.mu_mbps + self.k_sigma * self.std_mbps
        dyn_pps = self.mu_pps + self.k_sigma * self.std_pps
        mbps_thr = min(self.hard_mbps_cap, max(self.floor_mbps, dyn_mbps))
        pps_thr = min(self.hard_pps_cap, max(self.floor_pps, dyn_pps))
        return round(mbps_thr, 3), round(pps_thr, 1)

    def evaluate(self, mbps: float, pps: float) -> Dict[str, float | bool]:
        """Evalúa anomalía contra la línea base actual SIN modificarla todavía."""
        mbps_thr, pps_thr = self.dynamic_thresholds()
        z_mbps = (mbps - self.mu_mbps) / self.std_mbps if self.samples >= self.warmup_samples else 0.0
        z_pps = (pps - self.mu_pps) / self.std_pps if self.samples >= self.warmup_samples else 0.0
        return {
            "mu_mbps": round(self.mu_mbps, 3),
            "std_mbps": round(self.std_mbps, 3),
            "mu_pps": round(self.mu_pps, 1),
            "std_pps": round(self.std_pps, 1),
            "z_mbps": round(z_mbps, 2),
            "z_pps": round(z_pps, 2),
            "dyn_mbps_thr": mbps_thr,
            "dyn_pps_thr": pps_thr,
            "over_dyn_mbps": mbps >= mbps_thr,
            "over_dyn_pps": pps >= pps_thr,
            "over_hard_mbps": mbps >= self.hard_mbps_cap,
            "over_hard_pps": pps >= self.hard_pps_cap,
            "warmed_up": self.samples >= self.warmup_samples,
        }

    def update(self, mbps: float, pps: float, *, allow_learn: bool = True) -> None:
        """Actualiza la línea base solo si allow_learn=True (evita envenenamiento en ataque)."""
        if not allow_learn:
            return
        mbps = max(0.0, float(mbps))
        pps = max(0.0, float(pps))
        if self.samples == 0:
            self.mu_mbps = mbps
            self.mu_pps = pps
            self.var_mbps = 0.0
            self.var_pps = 0.0
        else:
            d_m = mbps - self.mu_mbps
            self.mu_mbps += self.alpha * d_m
            self.var_mbps = (1.0 - self.alpha) * (self.var_mbps + self.alpha * d_m * d_m)

            d_p = pps - self.mu_pps
            self.mu_pps += self.alpha * d_p
            self.var_pps = (1.0 - self.alpha) * (self.var_pps + self.alpha * d_p * d_p)
        self.samples += 1


@dataclass
class RiskAssessment:
    risk_score: int
    recommended_action: DecisionAction
    reasons: List[str]
    bpp: BPPAnalysis
    ewma: Dict[str, float | bool]
    attack_family: AttackFamily = AttackFamily.BENIGN
    ids_signature: Optional[str] = None


def compute_risk_score(
    *,
    mbps: float,
    pps: float,
    ewma_eval: Dict[str, float | bool],
    bpp: BPPAnalysis,
    role: Optional[str] = None,
    ids_alert: bool = False,
    ids_signature: Optional[str] = None,
    ip_proto: int = 0,
    dst_port: int = 0,
    meter_threshold: int = 40,
    drop_threshold: int = 75,
) -> RiskAssessment:
    """Motor único de puntuación de riesgo (0..100) que combina todas las señales sin conflictos."""
    score = 0
    reasons: List[str] = []

    attack_family = classify_cic_ddos2019(
        bpp=bpp,
        pps=pps,
        mbps=mbps,
        ip_proto=ip_proto,
        dst_port=dst_port,
        ids_alert=ids_alert,
    )

    # 1. Señal volumétrica (EWMA dinámico + tope duro)
    if ewma_eval["over_hard_mbps"]:
        score += 45
        reasons.append("over_hard_mbps")
    elif ewma_eval["over_dyn_mbps"]:
        score += 30
        reasons.append("over_ewma_mbps")

    if ewma_eval["over_hard_pps"]:
        score += 45
        reasons.append("over_hard_pps")
    elif ewma_eval["over_dyn_pps"]:
        score += 30
        reasons.append("over_ewma_pps")

    # 2. Señal de perfil de paquete (BPP / CIC-DDoS2019)
    if attack_family == AttackFamily.AMPLIFICATION_DRDOS:
        score += 40
        reasons.append(f"cic_amplification(udp/{dst_port})")
    elif bpp.profile == TrafficProfile.SMALL_PACKET_FLOOD:
        score += 35
        reasons.append(f"small_pkt_flood({bpp.bytes_per_pkt}B)")
    elif bpp.profile == TrafficProfile.BULK_LARGE_PACKET and not ids_alert and pps < 2500.0:
        # Tráfico pesado de paquetes grandes (~1200-1450 B) sin alerta IDS ni flood extremo de pps:
        # atenuamos para favorecer METER (rate-limit) en lugar de cortar una sesión legítima.
        if score >= drop_threshold:
            score = drop_threshold - 10
            reasons.append(f"bulk_https_softened({bpp.bytes_per_pkt}B)")
        elif score > 0:
            reasons.append(f"bulk_large_pkt({bpp.bytes_per_pkt}B)")

    # 3. Señal de identidad/rol (Fase 2 — degradación segura si role es None)
    norm_role = (role or "").strip().lower()
    if score > 0 and norm_role in ("visitante", "unknown", "unauthenticated"):
        score += 20
        reasons.append(f"low_trust_role({norm_role})")
    elif score >= drop_threshold and norm_role in ("docente", "administrativo") and bpp.profile == TrafficProfile.BULK_LARGE_PACKET and not ids_alert:
        score = drop_threshold - 10
        reasons.append(f"trusted_role_prefer_meter({norm_role})")

    # 4. Correlación IDS Suricata (Fase 3 — firma DoS L7/L4 confirmada)
    if ids_alert:
        score += 50
        reasons.append(f"suricata_dos_alert({ids_signature})" if ids_signature else "suricata_dos_alert")

    score = max(0, min(100, int(score)))
    if score >= drop_threshold:
        action = DecisionAction.DROP
    elif score >= meter_threshold:
        action = DecisionAction.METER
    else:
        action = DecisionAction.NONE

    return RiskAssessment(
        risk_score=score,
        recommended_action=action,
        reasons=reasons,
        bpp=bpp,
        ewma=ewma_eval,
        attack_family=attack_family,
        ids_signature=ids_signature,
    )


@dataclass
class ClientRecord:
    state: MitigationState = MitigationState.NORMAL
    meter_streak: int = 0
    drop_streak: int = 0
    calm_streak: int = 0
    drop_expires_at: float = 0.0
    last_drop_at: float = -1e9
    last_timeout_s: int = 0
    last_score: int = 0


@dataclass(frozen=True)
class StateTransition:
    key: Tuple[str, str]
    previous_state: MitigationState
    new_state: MitigationState
    changed: bool
    action: DecisionAction
    timeout_s: int
    escalated: bool
    assessment: RiskAssessment


class ClientMitigationFSM:
    """Máquina de estados determinista por (client_ip, server_ip) con histéresis anti-oscilación."""

    def __init__(
        self,
        *,
        enter_windows: int = 3,
        calm_windows: int = 5,
        base_timeout_s: int = 30,
        escalated_timeout_s: int = 120,
        recidivism_window_s: float = 180.0,
    ) -> None:
        self.enter_windows = int(enter_windows)
        self.calm_windows = int(calm_windows)
        self.base_timeout_s = int(base_timeout_s)
        self.escalated_timeout_s = int(escalated_timeout_s)
        self.recidivism_window_s = float(recidivism_window_s)
        self._records: Dict[Tuple[str, str], ClientRecord] = {}

    def get_record(self, client_ip: str, server_ip: str) -> ClientRecord:
        key = (client_ip, server_ip)
        if key not in self._records:
            self._records[key] = ClientRecord()
        return self._records[key]

    def step(
        self,
        client_ip: str,
        server_ip: str,
        assessment: RiskAssessment,
        now: float,
    ) -> StateTransition:
        key = (client_ip, server_ip)
        rec = self.get_record(client_ip, server_ip)
        prev = rec.state
        rec.last_score = assessment.risk_score
        escalated = False
        timeout_s = 0

        # 1. Si está en DROPPED, jamás se degrada antes del hard_timeout (evita oscilación)
        if rec.state == MitigationState.DROPPED:
            if now < rec.drop_expires_at:
                return StateTransition(
                    key=key,
                    previous_state=prev,
                    new_state=MitigationState.DROPPED,
                    changed=False,
                    action=DecisionAction.DROP,
                    timeout_s=rec.last_timeout_s,
                    escalated=False,
                    assessment=assessment,
                )
            # Expiró el DROP -> vuelve a NORMAL limpio y evalúa la muestra actual
            rec.state = MitigationState.NORMAL
            rec.meter_streak = 0
            rec.drop_streak = 0
            rec.calm_streak = 0

        # 2. Actualizar rachas según la acción recomendada
        if assessment.recommended_action == DecisionAction.DROP:
            rec.drop_streak += 1
            rec.meter_streak += 1
            rec.calm_streak = 0
        elif assessment.recommended_action == DecisionAction.METER:
            rec.meter_streak += 1
            rec.drop_streak = 0
            rec.calm_streak = 0
        else:
            rec.calm_streak += 1
            rec.meter_streak = 0
            rec.drop_streak = 0

        # 3. Transiciones con histéresis
        if rec.drop_streak >= self.enter_windows:
            is_recidivist = (now - rec.last_drop_at) <= self.recidivism_window_s
            timeout_s = self.escalated_timeout_s if is_recidivist else self.base_timeout_s
            escalated = is_recidivist
            rec.state = MitigationState.DROPPED
            rec.drop_expires_at = now + timeout_s
            rec.last_drop_at = now
            rec.last_timeout_s = timeout_s
            rec.meter_streak = 0
            rec.drop_streak = 0
            rec.calm_streak = 0
        elif rec.state == MitigationState.NORMAL and rec.meter_streak >= self.enter_windows:
            rec.state = MitigationState.METERED
            rec.calm_streak = 0
        elif rec.state == MitigationState.METERED and rec.calm_streak >= self.calm_windows:
            rec.state = MitigationState.NORMAL
            rec.calm_streak = 0
            rec.meter_streak = 0

        out_action = (
            DecisionAction.DROP
            if rec.state == MitigationState.DROPPED
            else (DecisionAction.METER if rec.state == MitigationState.METERED else DecisionAction.NONE)
        )
        return StateTransition(
            key=key,
            previous_state=prev,
            new_state=rec.state,
            changed=(rec.state != prev),
            action=out_action,
            timeout_s=timeout_s if rec.state == MitigationState.DROPPED else 0,
            escalated=escalated,
            assessment=assessment,
        )

    def manual_unblock(self, client_ip: str, server_ip: Optional[str] = None) -> List[Tuple[str, str]]:
        """Operación DTI: devuelve a NORMAL inmediatamente uno o todos los pares del cliente."""
        cleared: List[Tuple[str, str]] = []
        for key, rec in self._records.items():
            if key[0] == client_ip and (server_ip is None or key[1] == server_ip):
                if rec.state != MitigationState.NORMAL:
                    rec.state = MitigationState.NORMAL
                    rec.meter_streak = 0
                    rec.drop_streak = 0
                    rec.calm_streak = 0
                    rec.drop_expires_at = 0.0
                    cleared.append(key)
        return cleared
