"""Camino de prueba exterior (203.0.113.2) <-> LMS de ensayo (h5, 192.168.10.101:8080).

Sin un ensayo activo, el trafico del exterior se descarta en sw5 (lista blanca proactiva).
Para el simulacro de R5 se instalan permisos propios, con prefijo g2-r5demo- y
hard_timeout de 10 minutos, siguiendo el mismo recorrido que los ensayos E02/E04:
gw (sw5 p3) -> sw5 p1 -> sw1 p3 | sw1 p2 -> sw3 p1 -> sw3 p4 (h5), y ARP gw <-> h5.
Prioridad 1501 (como los ensayos): el drop de R5 (32000) siempre gana.

Uso en la VM app:  python3 tools/demo_path.py apply|remove|show
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from r5.floodlight import FloodlightBackend  # noqa: E402

PREFIX = "g2-r5demo-"
SW = {"sw1": "00:00:00:00:00:00:00:01", "sw3": "00:00:00:00:00:00:00:03", "sw5": "00:00:00:00:00:00:00:05"}
GW = {"mac": "fa:16:3e:d2:93:d8", "ip": "192.168.10.254"}          # gw ens4, sw5 puerto 3
H5 = {"mac": "fa:16:3e:ce:27:f8", "ip": "192.168.10.101"}          # h5 ens4, sw3 puerto 4
EXTERIOR, LMS_PORT, SECONDS = "203.0.113.2", 8080, 600
# (switch, puerto de entrada, puerto de salida) en el sentido gw -> h5
FORWARD = [("sw5", 3, 1), ("sw1", 3, 2), ("sw3", 1, 4)]


def rules() -> list:
    out = []

    def add(tag, sw, inp, outp, **match):
        out.append({"switch": SW[sw], "name": f"{PREFIX}{tag}-{sw}", "table": "0", "priority": "1501",
                    "active": "true", "idle_timeout": "0", "hard_timeout": str(SECONDS),
                    "in_port": str(inp), "actions": f"output={outp}", **match})

    for sw, inp, outp in FORWARD:
        add("tcp-ida", sw, inp, outp, eth_type="0x0800", eth_src=GW["mac"], eth_dst=H5["mac"], ip_proto="6",
            ipv4_src=f"{EXTERIOR}/32", ipv4_dst=f"{H5['ip']}/32", tcp_dst=str(LMS_PORT))
        add("arp-ida", sw, inp, outp, eth_type="0x0806", eth_src=GW["mac"], arp_spa=GW["ip"], arp_tpa=H5["ip"])
    for sw, inp, outp in FORWARD:
        add("tcp-vuelta", sw, outp, inp, eth_type="0x0800", eth_src=H5["mac"], eth_dst=GW["mac"], ip_proto="6",
            ipv4_src=f"{H5['ip']}/32", ipv4_dst=f"{EXTERIOR}/32", tcp_src=str(LMS_PORT))
        add("arp-vuelta", sw, outp, inp, eth_type="0x0806", eth_src=H5["mac"], arp_spa=H5["ip"], arp_tpa=GW["ip"])
    return out


def main(argv=None) -> None:
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["apply", "remove", "show"])
    p.add_argument("--floodlight", default="http://127.0.0.1:8080")
    p.add_argument("--seconds", type=int, default=SECONDS, help="vigencia de los permisos (hard_timeout)")
    a = p.parse_args(argv)
    flows = rules()
    for f in flows:
        f["hard_timeout"] = str(a.seconds)
    if a.action == "show":
        print(json.dumps(flows, indent=2))
        return
    done = []
    for f in flows:
        backend = FloodlightBackend(a.floodlight, f["switch"], PREFIX)
        if a.action == "apply":
            backend.install(f)
        else:
            backend.remove(f["name"])
        done.append(f["name"])
    print(json.dumps({"action": a.action, "rules": len(done), "lease_seconds": a.seconds if a.action == "apply" else 0}))


if __name__ == "__main__":
    main()
