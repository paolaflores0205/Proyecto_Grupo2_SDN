"""4.4 Lector de contadores por la API REST de Floodlight (solo lectura).

No instala ni borra nada: hace GET /wm/core/switch/<dpid>/port/json en cada switch.
Un switch que no responde queda en `errors` y los demás se leen igual.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Tuple

from .contadores import PortSample, parse_port_stats


@dataclass
class Snapshot:
    samples: Dict[Tuple[str, str], PortSample] = field(default_factory=dict)
    errors: Dict[str, str] = field(default_factory=dict)        # dpid -> motivo
    rejected: List[Tuple[str, str, str]] = field(default_factory=list)  # (dpid, puerto, motivo)


def read_snapshot(base_url: str, dpids: Iterable[str], timeout: float = 10.0,
                  clock: Callable[[], float] = time.time) -> Snapshot:
    snap = Snapshot()
    for dpid in dpids:
        url = f"{base_url.rstrip('/')}/wm/core/switch/{dpid}/port/json"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                payload = json.loads(resp.read())
        except urllib.error.HTTPError as exc:  # el switch respondió con error: se cierra y se informa
            exc.close()
            snap.errors[dpid] = f"HTTP {exc.code}"
            continue
        except (urllib.error.URLError, OSError, ValueError) as exc:
            snap.errors[dpid] = str(exc)
            continue
        parsed = parse_port_stats(payload, dpid, clock())
        for s in parsed.samples:
            snap.samples[(s.dpid, s.port)] = s
        snap.rejected.extend((dpid, port, why) for port, why in parsed.rejected)
    return snap
