"""4.1 Lectura de contadores de puerto (OpenFlow 1.3 vía Floodlight).

Convierte la respuesta de GET /wm/core/switch/<dpid>/port/json en muestras PortSample.
Acepta el formato de Floodlight 1.2 (camelCase) y el de otras versiones (snake_case).
Una entrada dañada se descarta con su motivo; nunca se lanza una excepción por datos.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

COUNTER_MAX = 2 ** 64  # los contadores de puerto de OpenFlow 1.3 son de 64 bits

_KEYS = {  # campo de la muestra -> nombres posibles en la respuesta
    "port": ("portNumber", "port_number", "port_no"),
    "rx_bytes": ("receiveBytes", "receive_bytes", "rx_bytes"),
    "tx_bytes": ("transmitBytes", "transmit_bytes", "tx_bytes"),
    "rx_packets": ("receivePackets", "receive_packets", "rx_packets"),
    "tx_packets": ("transmitPackets", "transmit_packets", "tx_packets"),
    "duration_sec": ("durationSec", "duration_sec"),
    "duration_nsec": ("durationNsec", "duration_nsec"),
}


@dataclass(frozen=True)
class PortSample:
    """Una lectura de un puerto. duration_s es el tiempo de vida del puerto según el switch."""
    dpid: str
    port: str
    rx_bytes: int      # bytes que entraron al switch por este puerto (los envió el equipo conectado)
    tx_bytes: int      # bytes que salieron del switch por este puerto (los recibió el equipo)
    rx_packets: int
    tx_packets: int
    duration_s: Optional[float]  # None si el switch no la informa
    taken_at: float    # reloj local al recibir la respuesta (respaldo si no hay duration_s)


@dataclass
class ParseResult:
    samples: List[PortSample] = field(default_factory=list)
    rejected: List[Tuple[str, str]] = field(default_factory=list)  # (puerto o '?', motivo)


def _get(entry: Dict[str, Any], name: str):
    for key in _KEYS[name]:
        if key in entry:
            return entry[key]
    return None


def _counter(value) -> Optional[int]:
    """Contador válido: entero entre 0 y 2^64-1 (Floodlight los manda como texto)."""
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if 0 <= number < COUNTER_MAX else None


def parse_port_stats(payload: Any, dpid: str, taken_at: float) -> ParseResult:
    """Extrae una muestra por puerto físico; ignora el puerto 'local' del bridge."""
    result = ParseResult()
    replies = payload.get("port_reply") if isinstance(payload, dict) else None
    if not isinstance(replies, list):
        result.rejected.append(("?", "respuesta sin port_reply"))
        return result
    for reply in replies:
        ports = reply.get("port") if isinstance(reply, dict) else None
        if not isinstance(ports, list):
            result.rejected.append(("?", "port_reply sin lista de puertos"))
            continue
        for entry in ports:
            if not isinstance(entry, dict):
                result.rejected.append(("?", "entrada que no es un objeto"))
                continue
            port = str(_get(entry, "port") or "").strip()
            if not port:
                result.rejected.append(("?", "puerto sin número"))
                continue
            if port.lower() == "local":
                continue  # interfaz interna del bridge, no es tráfico de la red
            values = {k: _counter(_get(entry, k)) for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")}
            bad = [k for k, v in values.items() if v is None]
            if bad:
                result.rejected.append((port, "contador inválido: " + ", ".join(bad)))
                continue
            sec, nsec = _counter(_get(entry, "duration_sec")), _counter(_get(entry, "duration_nsec"))
            duration = None if sec is None else sec + (nsec or 0) / 1e9
            result.samples.append(PortSample(dpid, port, values["rx_bytes"], values["tx_bytes"],
                                             values["rx_packets"], values["tx_packets"], duration, taken_at))
    return result
