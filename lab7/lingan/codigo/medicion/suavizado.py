"""4.6 Tasa suavizada con EWMA (P1) y su comparación con la tasa directa (P0).

P0 es la tasa de cada intervalo tal como la entrega compute_rate. P1 es la misma tasa pasada por un
promedio móvil exponencial (EWMA) cuyo peso depende del intervalo real entre lecturas:

    alpha = 1 - exp(-dt / tau)
    P1 = P1_anterior + alpha * (P0 - P1_anterior)

Con tau = 10 s y lecturas cada 2 s, alpha = 0,18: una ráfaga de un solo intervalo mueve P1 apenas un
18 % de su altura, mientras que una carga sostenida lleva P1 a su nivel en unas pocas constantes de
tiempo (95 % a los 3 tau). Como alpha sale de dt, dos pasos de 1 s y 3 s equivalen a uno de 4 s.

Una muestra sin tasa válida (None, negativa o no finita) no cambia P1: se conserva el último valor
y el punto queda como 'sin_dato'. El primer P0 válido inicia P1, salvo que se indique `inicial`.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple


def alpha_for(dt: float, tau: float) -> float:
    """Peso del nuevo valor para un intervalo dt (s) y una constante de tiempo tau (s)."""
    if not tau > 0:
        raise ValueError("tau debe ser mayor que 0")
    if not dt > 0:
        return 0.0
    return 1.0 - math.exp(-dt / tau)


@dataclass(frozen=True)
class Point:
    t: float                  # fin del intervalo, en segundos desde el inicio de la serie
    dt: float                 # duración del intervalo (reloj del switch)
    p0: Optional[float]       # tasa directa del intervalo; None si no hubo tasa válida
    p1: Optional[float]       # tasa suavizada al final del intervalo
    status: str               # 'ok' | 'sin_dato'


def _usable(value) -> bool:
    return isinstance(value, (int, float)) and math.isfinite(value) and value >= 0


def ewma_series(samples: Iterable[Tuple[float, float, Optional[float]]], tau: float,
                initial: Optional[float] = None) -> List[Point]:
    """Convierte (t, dt, P0) en puntos con P0 y P1."""
    if not tau > 0:
        raise ValueError("tau debe ser mayor que 0")
    p1, points = initial, []
    for t, dt, p0 in samples:
        if not _usable(p0):
            points.append(Point(t, dt, None, p1, "sin_dato"))
            continue
        p1 = float(p0) if p1 is None else p1 + alpha_for(dt, tau) * (p0 - p1)
        points.append(Point(t, dt, float(p0), p1, "ok"))
    return points


@dataclass(frozen=True)
class Comparison:
    """Cómo se ven P0 y P1 frente a un mismo umbral dentro de una ventana [inicio, fin]."""
    umbral: float
    muestras: int
    sin_dato: int
    pico_p0: Optional[float]
    pico_p1: Optional[float]
    media_p0: Optional[float]
    p1_final: Optional[float]
    sobre_umbral_p0: int        # cuántos intervalos superan el umbral
    sobre_umbral_p1: int
    primer_cruce_p0: Optional[float]   # t del primer intervalo sobre el umbral
    primer_cruce_p1: Optional[float]

    @property
    def alerta_p0(self) -> bool:
        return self.sobre_umbral_p0 > 0

    @property
    def alerta_p1(self) -> bool:
        return self.sobre_umbral_p1 > 0

    @property
    def atenuacion(self) -> Optional[float]:
        """Pico de P1 dividido entre pico de P0 (1 = sin atenuación)."""
        if not self.pico_p0:
            return None
        return self.pico_p1 / self.pico_p0

    @property
    def retraso_p1(self) -> Optional[float]:
        """Segundos que tarda P1 en cruzar el umbral después de P0."""
        if self.primer_cruce_p0 is None or self.primer_cruce_p1 is None:
            return None
        return self.primer_cruce_p1 - self.primer_cruce_p0


def compare(points: Sequence[Point], umbral: float, inicio: float = -math.inf,
            fin: float = math.inf) -> Comparison:
    """Resume P0 y P1 de los puntos con inicio <= t <= fin."""
    window = [p for p in points if inicio <= p.t <= fin]
    valid = [p for p in window if p.status == "ok"]
    p0s = [p.p0 for p in valid]
    p1s = [p.p1 for p in valid]
    over0 = [p.t for p in valid if p.p0 > umbral]
    over1 = [p.t for p in valid if p.p1 > umbral]
    return Comparison(
        umbral=umbral, muestras=len(window), sin_dato=len(window) - len(valid),
        pico_p0=max(p0s) if p0s else None, pico_p1=max(p1s) if p1s else None,
        media_p0=sum(p0s) / len(p0s) if p0s else None, p1_final=p1s[-1] if p1s else None,
        sobre_umbral_p0=len(over0), sobre_umbral_p1=len(over1),
        primer_cruce_p0=over0[0] if over0 else None, primer_cruce_p1=over1[0] if over1 else None)
