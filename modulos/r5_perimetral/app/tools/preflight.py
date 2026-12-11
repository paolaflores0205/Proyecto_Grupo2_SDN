"""Chequeo previo a la demo de R5 (desde la PC, sin sudo). Uso: python tools/preflight.py

Revisa por SSH (puertos DNAT del gateway) que la maqueta este lista para demostrar R5:
servicio y frenos, Floodlight y sw5, reglas sobrantes de pruebas anteriores, IDS y colector,
disco del IDS, relojes y el exterior simulado. Solo lee: no cambia nada en ningun nodo.
"""
from __future__ import annotations

import json
import subprocess
import sys

GW = "10.20.12.231"
PORT = {"gw": 22, "app": 5810, "ids": 5808}
FL_RULES = "http://127.0.0.1:8080/wm/staticflowpusher/list/00:00:00:00:00:00:00:05/json"
results = []


def ssh(node: str, command: str, timeout: int = 25) -> str:
    out = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-p", str(PORT[node]),
                          f"ubuntu@{GW}", command], capture_output=True, text=True, timeout=timeout)
    return out.stdout.strip()


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append(ok)
    print(f"[{'OK' if ok else 'FALLA'}] {name}" + (f" - {detail}" if detail else ""), flush=True)


def main() -> int:
    try:
        raw = ssh("app", "systemctl is-active sdn-r5; readlink /opt/sdn-r5/current; "
                         "curl -s -m 5 127.0.0.1:9451/r5/health; echo; "
                         f"curl -s -m 10 {FL_RULES}; echo; timedatectl show -p NTPSynchronized --value")
    except subprocess.TimeoutExpired:
        check("SSH a la VM app", False, "sin respuesta: revisar VPN o el gateway")
        return 1
    lines = raw.splitlines()
    if len(lines) < 5:
        check("SSH a la VM app", False, "respuesta incompleta")
        return 1
    active, release, health_raw, rules_raw, ntp_app = lines[0], lines[1], lines[2], lines[3], lines[-1]
    check("Servicio sdn-r5 activo", active == "active", release.rsplit("/", 1)[-1])
    try:
        health = json.loads(health_raw)
        fl, brakes = health["floodlight"], health.get("brakes", {})
        check("Floodlight responde y ve los 5 switches", fl.get("ok") and fl.get("switches") == 5,
              f"{fl.get('switches')} switches")
        check("sw5 (borde) conectado", bool(fl.get("edge_connected")))
        check("Frenos sin activar", not brakes.get("engaged", False),
              f"{brakes.get('active_blocks', '?')} bloqueos activos de {brakes.get('max_active_blocks', '?')}")
        check("Sin errores con Floodlight desde el arranque", health["stats"]["errors"] == 0,
              f"{health['stats']['lines']} eventos recibidos desde {health['started_at'][:16]}")
    except (ValueError, KeyError) as exc:
        check("API de salud de R5", False, str(exc))
    try:
        names = [n for entry in list(json.loads(rules_raw).values())[0] for n in entry]
        leftovers = sorted(n for n in names if n.startswith("g2-r5"))
        check("Sin reglas sobrantes de R5 o de demos en sw5", not leftovers,
              ", ".join(leftovers[:6]) + (" ..." if len(leftovers) > 6 else ""))
    except (ValueError, IndexError, AttributeError) as exc:
        check("Lista de reglas de sw5", False, str(exc))
    check("Reloj de la VM app sincronizado (NTP)", ntp_app == "yes")

    ids = ssh("ids", "systemctl is-active suricata; systemctl is-active sdn-r5-collector; "
                     "df --output=pcent / | tail -1; echo $(( $(date +%s) - $(stat -c %Y /var/log/suricata/eve.json) )); "
                     "timedatectl show -p NTPSynchronized --value").splitlines()
    if len(ids) >= 5:
        check("Suricata activo", ids[0] == "active")
        check("Colector sdn-r5-collector activo", ids[1] == "active")
        used = int(ids[2].strip().rstrip("%") or 100)
        check("Disco del IDS con espacio", used < 85, f"{used} % usado")
        check("eve.json se esta escribiendo", int(ids[3]) < 300, f"ultima escritura hace {ids[3]} s")
        check("Reloj del IDS sincronizado (NTP)", ids[4] == "yes")
    else:
        check("SSH al IDS", False, "respuesta incompleta")

    gw = ssh("gw", "ip netns list | grep -c '^g2-p03-exterior' ; ip -br addr show p03-wan0 | awk '{print $3}'").splitlines()
    check("Exterior simulado (netns g2-p03-exterior) presente", bool(gw) and gw[0] == "1",
          gw[1] if len(gw) > 1 else "")

    bad = results.count(False)
    print(f"\n{'LISTO PARA LA DEMO' if not bad else f'{bad} PUNTO(S) A REVISAR'} ({len(results)} chequeos)")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
