"""4.2 Cálculo de la tasa de tráfico entre dos lecturas de un mismo puerto (equivale a R4-01).

compute_rate(t0, t1) devuelve bits y paquetes por segundo en cada sentido. Nunca divide por
cero ni devuelve valores negativos: los casos especiales quedan marcados en `status`.

  ok                  tasa válida
  desborde            un contador pasó de 2^64-1 a 0; la diferencia se corrige y la tasa es válida
  mismo_instante      el intervalo es 0 o menor que el mínimo: no hay tasa
  contador_reiniciado el puerto se recreó o sus contadores volvieron a cero: no hay tasa
  puertos_distintos   las lecturas no son del mismo puerto: no hay tasa
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .contadores import COUNTER_MAX, PortSample

WRAP_MARGIN = 2 ** 32  # un contador "cerca del máximo" que vuelve a un valor bajo se trata como desborde


@dataclass(frozen=True)
class Rate:
    dpid: str
    port: str
    interval_s: Optional[float]
    rx_bps: Optional[float]   # lo que el equipo conectado envió hacia la red
    tx_bps: Optional[float]   # lo que la red entregó al equipo conectado
    rx_pps: Optional[float]
    tx_pps: Optional[float]
    rx_bytes: Optional[int]   # bytes en el intervalo (para sumar sin redondeos)
    tx_bytes: Optional[int]
    status: str

    @property
    def valid(self) -> bool:
        return self.status in ("ok", "desborde")


def _delta(c0: int, c1: int):
    """Diferencia de un contador de 64 bits: (valor, 'ok' | 'desborde' | 'reinicio')."""
    if c1 >= c0:
        return c1 - c0, "ok"
    if c0 >= COUNTER_MAX - WRAP_MARGIN and c1 < WRAP_MARGIN:
        return c1 + COUNTER_MAX - c0, "desborde"
    return None, "reinicio"


def _empty(t0: PortSample, status: str, interval: Optional[float] = None) -> Rate:
    return Rate(t0.dpid, t0.port, interval, None, None, None, None, None, None, status)


def compute_rate(t0: PortSample, t1: PortSample, min_interval_s: float = 0.5) -> Rate:
    """Tasa entre t0 y t1. El intervalo sale del reloj del switch (duration_s); si falta, del local."""
    if (t0.dpid, t0.port) != (t1.dpid, t1.port):
        return _empty(t0, "puertos_distintos")
    if t0.duration_s is not None and t1.duration_s is not None:
        if t1.duration_s < t0.duration_s:
            return _empty(t0, "contador_reiniciado")  # el puerto volvió a crearse
        interval = t1.duration_s - t0.duration_s
    else:
        interval = t1.taken_at - t0.taken_at
    if interval <= 0 or interval < min_interval_s:
        return _empty(t0, "mismo_instante", max(interval, 0.0))
    deltas, statuses = {}, set()
    for name in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets"):
        value, status = _delta(getattr(t0, name), getattr(t1, name))
        if value is None:
            return _empty(t0, "contador_reiniciado", interval)
        deltas[name] = value
        statuses.add(status)
    return Rate(t0.dpid, t0.port, interval,
                deltas["rx_bytes"] * 8 / interval, deltas["tx_bytes"] * 8 / interval,
                deltas["rx_packets"] / interval, deltas["tx_packets"] / interval,
                deltas["rx_bytes"], deltas["tx_bytes"],
                "desborde" if "desborde" in statuses else "ok")
