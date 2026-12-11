"""Operador del simulacro R5 (VM app, usuario ubuntu): reacciona a los bloqueos como lo haria el DTI.

Secuencia, sincronizada con tools/demo_attacks.sh en gw:
  E1  espera el bloqueo por severidad 1, lo muestra y desbloquea a mano.
  E3  espera el bloqueo por 3 alertas de severidad 2, lo muestra y desbloquea.
  E4  agrega 203.0.113.2 a la lista negra, recarga el feed, espera el bloqueo y
      luego restaura la lista original (la IP sale del feed y se desbloquea sola).
Al final imprime los incidentes del simulacro con sus tiempos.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ADMIN = "http://127.0.0.1:9451"
BLACKLIST = Path("/var/lib/sdn-r5/blacklist.txt")
ATTACKER = "203.0.113.2"


def call(path, method="GET"):
    req = urllib.request.Request(ADMIN + path, method=method, data=b"{}" if method == "POST" else None)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def log(msg):
    print(f"[{datetime.now(timezone.utc).isoformat(timespec='milliseconds')}] {msg}", flush=True)


def wait_block(rule, timeout=1800):
    end = time.time() + timeout
    while time.time() < end:
        for b in call("/r5/blocks"):
            if b["ip"] == ATTACKER and b["policy_rule"] == rule:
                log(f"  BLOQUEO regla {rule}: {b['reason']} | reglas {b['rules']} | vence {b['expires_at']}")
                return b
        time.sleep(0.5)
    log(f"  no aparecio el bloqueo de la regla {rule} en {timeout} s")
    return None


def main():
    start = datetime.now(timezone.utc).isoformat()
    log("Operador listo. Lanza ahora el simulacro en gw.")
    for label, rule in (("E1 Nmap NSE", 4), ("E3 /etc/passwd x3", 5)):
        log(f"== {label}")
        if wait_block(rule):
            time.sleep(8)
            log(f"  desbloqueo manual: {call('/r5/blocks/' + ATTACKER, 'DELETE')}")

    log("== E4 lista negra")
    original = BLACKLIST.read_text(encoding="utf-8")
    time.sleep(10)
    BLACKLIST.write_text(original + f"{ATTACKER}  # simulacro E4 (temporal)\n", encoding="utf-8")
    log(f"  feed recargado con {ATTACKER}: {call('/r5/feed/reload', 'POST')['added_networks']}")
    try:
        if wait_block(2):
            time.sleep(15)
    finally:
        BLACKLIST.write_text(original, encoding="utf-8")
        log(f"  lista original restaurada; retiradas: {call('/r5/feed/reload', 'POST')['removed_networks']}")

    log("== Incidentes del simulacro (sin los de severidad 3 del banner del servidor)")
    for r in call("/r5/incidents?since=" + start):
        if r["action"] == "LOG" and r.get("severity") == 3:
            continue
        print(json.dumps({k: r.get(k) for k in ("event_at", "action", "policy_rule", "signature", "src_ip",
                                                 "dest_ip", "detection_to_decision_ms", "decision_to_install_ms",
                                                 "rules", "errors")}, ensure_ascii=False), flush=True)
    log("Fin")


if __name__ == "__main__":
    sys.exit(main())
