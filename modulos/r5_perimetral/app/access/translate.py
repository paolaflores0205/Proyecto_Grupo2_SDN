"""R2-03: traduccion de politicas a flujos OpenFlow, con precedencia del deny.

Hoy el adaptador del portal solo instala permisos (lista blanca). Esta funcion
agrega reglas deny explicitas con mayor prioridad, para que una denegacion
gane siempre sobre un permiso que coincida con el mismo trafico.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Tuple

from .authz import Decision, Resource

PERMIT_PRIORITY = 400   # misma prioridad que los permisos actuales del portal
DENY_PRIORITY = 450     # por encima de cualquier permiso de sesion
PREFIX = "g2-r2"


@dataclass(frozen=True)
class Client:
    ip: str
    mac: str
    switch_dpid: str
    in_port: int


@dataclass(frozen=True)
class PolicyEntry:
    role: str
    resource: Resource
    decision: Decision


def _match(client: Client, res: Resource) -> Dict[str, str]:
    proto = "6" if res.transport.lower() == "tcp" else "17"
    return {
        "in_port": str(client.in_port), "eth_src": client.mac, "eth_type": "0x0800",
        "ip_proto": proto, "ipv4_src": client.ip, "ipv4_dst": res.ip,
        ("tcp_dst" if proto == "6" else "udp_dst"): str(res.port),
    }


def translate_policy(policies: Iterable[PolicyEntry], client: Client,
                     out_port: Callable[[Resource], int]) -> List[dict]:
    """Genera un flujo por politica: PERMIT -> salida hacia el recurso; DENY -> drop con mas prioridad."""
    flows: List[dict] = []
    seen = set()
    for p in policies:
        if not isinstance(p.decision, Decision):
            raise ValueError(f"Decision invalida: {p.decision!r}")
        kind = "deny" if p.decision is Decision.DENY else "permit"
        name = f"{PREFIX}-{client.ip.replace('.', '-')}-{p.resource.code}-{kind}"
        if name in seen:
            continue
        seen.add(name)
        flow = {"switch": client.switch_dpid, "name": name, "table": "0", "active": "true",
                **_match(client, p.resource)}
        if p.decision is Decision.DENY:
            flow.update(priority=str(DENY_PRIORITY), actions="")
        else:
            flow.update(priority=str(PERMIT_PRIORITY), actions=f"output={out_port(p.resource)}")
        flows.append(flow)
    return flows


_MATCH_KEYS = ("switch", "table", "in_port", "eth_src", "eth_type", "ip_proto",
               "ipv4_src", "ipv4_dst", "tcp_dst", "udp_dst")


def effective_actions(flows: Iterable[dict]) -> Dict[Tuple, str]:
    """Para cada match identico, la accion del flujo de mayor prioridad (como lo resuelve el switch)."""
    best: Dict[Tuple, Tuple[int, str]] = {}
    for f in flows:
        key = tuple(f.get(k) for k in _MATCH_KEYS)
        prio = int(f["priority"])
        if key not in best or prio > best[key][0]:
            best[key] = (prio, f["actions"])
    return {k: v[1] for k, v in best.items()}
