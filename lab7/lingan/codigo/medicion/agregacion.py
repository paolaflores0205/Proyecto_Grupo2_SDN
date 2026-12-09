"""4.3 Agregación por host sin contar dos veces el mismo tráfico.

Un paquete de h1 a app atraviesa sw2, sw1 y sw5: sumar todos los puertos lo contaría tres
veces. Por eso solo se usan los puertos de BORDE (donde está conectado cada equipo):

  - lo que envía un equipo  = bytes que ENTRAN al switch por su puerto de borde (rx)
  - lo que recibe un equipo = bytes que SALEN del switch por su puerto de borde (tx)
  - lo que entra a la red   = suma de rx de los puertos de borde (cada paquete entra una vez)

Los puertos troncales (entre switches) y los espejos GRE hacia el IDS se ignoran y se informan.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple, Union

from .tasas import Rate

PortKey = Tuple[str, str]  # (dpid, puerto)


class InventoryError(ValueError):
    """Inventario inconsistente: la medición no debe correr con él."""


@dataclass(frozen=True)
class Inventory:
    edges: Dict[PortKey, str]        # puerto de borde -> equipo conectado
    trunks: frozenset                # puertos entre switches
    mirrors: frozenset               # puertos espejo hacia el IDS

    def role(self, key: PortKey) -> str:
        if key in self.edges:
            return "borde"
        if key in self.trunks:
            return "troncal"
        if key in self.mirrors:
            return "espejo"
        return "desconocido"


def load_inventory(source: Union[str, Path, dict]) -> Inventory:
    """{"switches": {"<dpid>": {"borde": {"3": "h1"}, "troncal": ["1"], "espejo": ["6"]}}}"""
    raw = source if isinstance(source, dict) else json.loads(Path(source).read_text(encoding="utf-8"))
    switches = raw.get("switches") if isinstance(raw, dict) else None
    if not isinstance(switches, dict) or not switches:
        raise InventoryError("inventario sin switches")
    edges, trunks, mirrors, seen_hosts = {}, set(), set(), set()
    for dpid, spec in switches.items():
        for port, host in (spec.get("borde") or {}).items():
            key = (dpid, str(port))
            if host in seen_hosts:
                raise InventoryError(f"{host} aparece en dos puertos de borde")
            seen_hosts.add(host)
            edges[key] = host
        trunks.update((dpid, str(p)) for p in spec.get("troncal") or [])
        mirrors.update((dpid, str(p)) for p in spec.get("espejo") or [])
    overlap = (set(edges) & trunks) | (set(edges) & mirrors) | (trunks & mirrors)
    if overlap:
        raise InventoryError(f"puertos con dos roles: {sorted(overlap)}")
    return Inventory(edges, frozenset(trunks), frozenset(mirrors))


@dataclass
class HostTraffic:
    host: str
    port: PortKey
    sends_bps: Optional[float]
    receives_bps: Optional[float]
    sends_bytes: Optional[int]
    receives_bytes: Optional[int]
    status: str


@dataclass
class Aggregate:
    hosts: Dict[str, HostTraffic] = field(default_factory=dict)
    ingress_bytes: int = 0                    # tráfico que entró a la red (contado una vez)
    naive_rx_bytes: int = 0                   # suma de rx de TODOS los puertos (cuenta de más)
    complete: bool = True                     # False si algún puerto de borde no tuvo tasa válida
    ignored: List[Tuple[str, str, str]] = field(default_factory=list)  # (dpid, puerto, rol)

    @property
    def double_count_factor(self) -> Optional[float]:
        return self.naive_rx_bytes / self.ingress_bytes if self.ingress_bytes else None


def aggregate(rates: Iterable[Rate], inventory: Inventory) -> Aggregate:
    out = Aggregate()
    for r in rates:
        key = (r.dpid, r.port)
        if r.valid and r.port.isdigit() and inventory.role(key) != "espejo":
            out.naive_rx_bytes += r.rx_bytes or 0
        role = inventory.role(key)
        if role != "borde":
            out.ignored.append((r.dpid, r.port, role))
            continue
        host = inventory.edges[key]
        if not r.valid:
            out.complete = False
            out.hosts[host] = HostTraffic(host, key, None, None, None, None, r.status)
            continue
        out.hosts[host] = HostTraffic(host, key, r.rx_bps, r.tx_bps, r.rx_bytes, r.tx_bytes, r.status)
        out.ingress_bytes += r.rx_bytes or 0
    for key, host in inventory.edges.items():
        if host not in out.hosts:
            out.complete = False
            out.hosts[host] = HostTraffic(host, key, None, None, None, None, "sin_lectura")
    return out
