"""E5 - Camino de prueba h1 (192.168.10.1) <-> internet de prueba (203.0.113.0/24) por el plano de datos.

Recorrido: h1 (sw2 p3) -> sw2 p1 -> sw1 p1 | sw1 p3 -> sw5 p1 -> sw5 p3 (gw), y ARP h1 <-> gw.
Prioridad 1501 y hard_timeout limitado: el drop de R5 (32000) siempre gana y todo se retira solo.

Uso en la VM app: python3 tools/e5_path.py apply|remove|show [--seconds 1200]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from r5.floodlight import FloodlightBackend  # noqa: E402

PREFIX = "g2-r5e5-"
SW = {"sw1": "00:00:00:00:00:00:00:01", "sw2": "00:00:00:00:00:00:00:02", "sw5": "00:00:00:00:00:00:00:05"}
H1 = {"mac": "fa:16:3e:53:96:3e", "ip": "192.168.10.1"}   # h1 ens4, sw2 puerto 3
GW = {"mac": "fa:16:3e:d2:93:d8", "ip": "192.168.10.254"} # gw ens4, sw5 puerto 3
NET = "203.0.113.0/24"
FORWARD = [("sw2", 3, 1), ("sw1", 1, 3), ("sw5", 1, 3)]   # (switch, entrada, salida) h1 -> gw


def rules(seconds: int) -> list:
    out = []

    def add(tag, sw, inp, outp, **match):
        out.append({"switch": SW[sw], "name": f"{PREFIX}{tag}-{sw}", "table": "0", "priority": "1501",
                    "active": "true", "idle_timeout": "0", "hard_timeout": str(seconds),
                    "in_port": str(inp), "actions": f"output={outp}", **match})

    for sw, inp, outp in FORWARD:
        add("ip-ida", sw, inp, outp, eth_type="0x0800", eth_src=H1["mac"], eth_dst=GW["mac"],
            ipv4_src=f"{H1['ip']}/32", ipv4_dst=NET)
        add("arp-ida", sw, inp, outp, eth_type="0x0806", eth_src=H1["mac"], arp_spa=H1["ip"], arp_tpa=GW["ip"])
        add("ip-vuelta", sw, outp, inp, eth_type="0x0800", eth_src=GW["mac"], eth_dst=H1["mac"],
            ipv4_src=NET, ipv4_dst=f"{H1['ip']}/32")
        add("arp-vuelta", sw, outp, inp, eth_type="0x0806", eth_src=GW["mac"], arp_spa=GW["ip"], arp_tpa=H1["ip"])
    return out


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["apply", "remove", "show"])
    p.add_argument("--seconds", type=int, default=1200)
    p.add_argument("--floodlight", default="http://127.0.0.1:8080")
    a = p.parse_args(argv)
    flows = rules(a.seconds)
    if a.action == "show":
        print(json.dumps(flows, indent=2))
        return
    for f in flows:
        backend = FloodlightBackend(a.floodlight, f["switch"], PREFIX)
        backend.install(f) if a.action == "apply" else backend.remove(f["name"])
    print(json.dumps({"action": a.action, "rules": len(flows), "lease_seconds": a.seconds if a.action == "apply" else 0}))


if __name__ == "__main__":
    main()
