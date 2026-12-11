"""Ayudante del presentador de R5 (VM app, usuario ubuntu, sin sudo).

  python3 tools/demo_r5.py estado                 salud del servicio, Floodlight y frenos
  python3 tools/demo_r5.py vigilar                incidentes en vivo (Ctrl+C para salir)
  python3 tools/demo_r5.py incidentes [-n 10]     ultimos incidentes con sus tiempos
  python3 tools/demo_r5.py bloqueos               IPs bloqueadas y cuando vencen
  python3 tools/demo_r5.py reglas                 drops de R5 en sw5 y paquetes ya descartados
  python3 tools/demo_r5.py desbloquear <ip>       desbloqueo manual del operador
  python3 tools/demo_r5.py feed-agregar <ip|red|dominio>   agrega a la lista negra y recarga
  python3 tools/demo_r5.py feed-quitar <ip|red|dominio>    lo quita y recarga

Las horas se muestran en hora de Lima (UTC-5). Las alertas de severidad 3 (solo registro) se
ocultan salvo con --todos.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ADMIN = "http://127.0.0.1:9451"
FLOODLIGHT = "http://127.0.0.1:8080"
EDGE = "00:00:00:00:00:00:00:05"
BLACKLIST = Path("/var/lib/sdn-r5/blacklist.txt")
LIMA = timezone(timedelta(hours=-5))
RULE_NAMES = {0: "recuperado", 1: "lista blanca", 2: "lista negra", 3: "dominio malicioso",
              4: "severidad 1", 5: "severidad 2 x3", 6: "severidad 3"}


def call(url: str, method: str = "GET"):
    data = b"{}" if method == "POST" else None
    with urllib.request.urlopen(urllib.request.Request(url, method=method, data=data), timeout=15) as r:
        return json.loads(r.read())


def hora(iso) -> str:
    if not iso:
        return "--:--:--"
    return datetime.fromisoformat(iso).astimezone(LIMA).strftime("%H:%M:%S")


def ms(value) -> str:
    return "-" if value is None else f"{value:.0f} ms"


def interesting(rec: dict, everything: bool) -> bool:
    return everything or not (rec.get("action") == "LOG" and rec.get("severity") == 3)


def describe(rec: dict) -> str:
    action = rec.get("action", "?")
    head = f"{hora(rec.get('event_at'))}  {action:<5} regla {rec.get('policy_rule')} ({RULE_NAMES.get(rec.get('policy_rule'), '?')})"
    lines = [head, f"          {rec.get('reason', '')}"]
    who = f"{rec.get('src_ip')} -> {rec.get('dest_ip')}"
    if rec.get("domain"):
        who += f"  dominio {rec['domain']}"
    lines.append(f"          {who}")
    if action == "BLOCK":
        lines.append(f"          bloqueadas {', '.join(rec.get('blocked_ips') or []) or '-'} por {rec.get('duration_s')} s;"
                     f" deteccion->decision {ms(rec.get('detection_to_decision_ms'))},"
                     f" decision->regla {ms(rec.get('decision_to_install_ms'))}")
    if rec.get("brake"):
        lines.append(f"          FRENO: {rec['brake']} (sin bloquear: {', '.join(rec.get('throttled_ips') or [])})")
    if rec.get("errors"):
        lines.append(f"          ERRORES: {'; '.join(rec['errors'])}")
    return "\n".join(lines)


def cmd_estado(_a) -> int:
    h = call(f"{ADMIN}/r5/health")
    fl, br, st = h["floodlight"], h.get("brakes", {}), h["stats"]
    print(f"Servicio sdn-r5 activo desde {hora(h['started_at'])} (hora de Lima)")
    if fl.get("ok"):
        print(f"Floodlight: {fl['switches']} switches conectados; sw5 (borde) {'conectado' if fl['edge_connected'] else 'DESCONECTADO'}")
    else:
        print(f"Floodlight: NO RESPONDE ({fl.get('error')})")
    print(f"Eventos recibidos del IDS: {st['lines']} (duplicados descartados {st['duplicates']}); "
          f"incidentes {st['incidents']}; reglas instaladas {st['blocks_installed']}; errores {st['errors']}")
    if br:
        print(f"Frenos: {br['active_blocks']} de {br['max_active_blocks']} IPs bloqueadas; "
              f"{br['new_blocks_last_minute']} de {br['max_new_blocks_per_minute']} bloqueos nuevos en el ultimo minuto; "
              f"{'ACTIVO' if br['engaged'] else 'sin activar'}; IPs frenadas {br['throttled_ips']}")
    print(f"Ultimo evento del IDS: {hora(st.get('last_event_at'))}")
    return 0


def cmd_bloqueos(_a) -> int:
    blocks = call(f"{ADMIN}/r5/blocks")
    if not blocks:
        print("No hay IPs bloqueadas.")
        return 0
    now = datetime.now(timezone.utc)
    for b in blocks:
        left = int((datetime.fromisoformat(b["expires_at"]) - now).total_seconds())
        print(f"{b['ip']:<16} vence en {left:>5} s  regla {b['policy_rule']} ({RULE_NAMES.get(b['policy_rule'], '?')})  {b['reason']}")
    return 0


def cmd_reglas(_a) -> int:
    flows = call(f"{FLOODLIGHT}/wm/core/switch/{EDGE}/flow/json").get("flows", [])
    ours = [f for f in flows if str(f.get("priority")) == "32000"]
    if not ours:
        print("sw5 no tiene drops de R5 en este momento.")
        return 0
    for f in ours:
        m = f.get("match", {})
        what = (f"entrada por puerto {m.get('in_port')} desde {m.get('ipv4_src')}" if m.get("ipv4_src")
                else f"salida hacia {m.get('ipv4_dst')}")
        print(f"DROP {what:<45} paquetes descartados {f.get('packet_count', f.get('packetCount', '?')):>6}  "
              f"activo hace {f.get('duration_sec', f.get('durationSeconds', '?'))} s de {f.get('hard_timeout_s', f.get('hardTimeoutSec', '?'))} s")
    return 0


def cmd_incidentes(a) -> int:
    recs = [r for r in call(f"{ADMIN}/r5/incidents") if interesting(r, a.todos)][-a.n:]
    if not recs:
        print("Sin incidentes que mostrar.")
    for r in recs:
        print(describe(r))
    return 0


def cmd_vigilar(a) -> int:
    since = datetime.now(timezone.utc).isoformat()
    print(f"Vigilando incidentes desde {hora(since)} (hora de Lima). Ctrl+C para salir.", flush=True)
    seen = set()
    try:
        while True:
            for r in call(f"{ADMIN}/r5/incidents?since={since}"):
                key = (r.get("incident_id"), r.get("decided_at"))
                if key in seen or not interesting(r, a.todos):
                    seen.add(key)
                    continue
                seen.add(key)
                print(describe(r), flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nFin de la vigilancia.")
    return 0


def cmd_desbloquear(a) -> int:
    r = call(f"{ADMIN}/r5/blocks/{a.valor}", "DELETE")
    print(f"{a.valor}: {len(r['removed'])} reglas retiradas ({', '.join(r['removed']) or 'no tenia reglas'})")
    return 0


def _reload() -> None:
    r = call(f"{ADMIN}/r5/feed/reload", "POST")
    for key, label in (("added_networks", "redes agregadas"), ("removed_networks", "redes retiradas"),
                       ("added_domains", "dominios agregados"), ("removed_domains", "dominios retirados")):
        if r.get(key):
            print(f"  {label}: {', '.join(r[key])}")
    for item in r.get("ignored", []):
        print(f"  ignorado linea {item['line']} ({item['text']}): {item['reason']}")


def cmd_feed_agregar(a) -> int:
    text = BLACKLIST.read_text(encoding="utf-8")
    if any(line.split("#", 1)[0].strip() == a.valor for line in text.splitlines()):
        print(f"{a.valor} ya estaba en la lista negra.")
    else:
        BLACKLIST.write_text(text.rstrip("\n") + f"\n{a.valor}  # demo_r5 {datetime.now(LIMA):%Y-%m-%d %H:%M}\n",
                             encoding="utf-8")
        print(f"{a.valor} agregado a {BLACKLIST}; recargando el feed:")
    _reload()
    return 0


def cmd_feed_quitar(a) -> int:
    lines = BLACKLIST.read_text(encoding="utf-8").splitlines()
    keep = [line for line in lines if line.split("#", 1)[0].strip() != a.valor]
    if len(keep) == len(lines):
        print(f"{a.valor} no estaba en la lista negra.")
        return 1
    BLACKLIST.write_text("\n".join(keep) + "\n", encoding="utf-8")
    print(f"{a.valor} retirado de {BLACKLIST}; recargando el feed:")
    _reload()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Ayudante del presentador de R5")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("estado", "bloqueos", "reglas"):
        sub.add_parser(name)
    for name in ("incidentes", "vigilar"):
        p = sub.add_parser(name)
        p.add_argument("--todos", action="store_true", help="incluye las alertas de severidad 3")
        if name == "incidentes":
            p.add_argument("-n", type=int, default=10)
    for name in ("desbloquear", "feed-agregar", "feed-quitar"):
        sub.add_parser(name).add_argument("valor")
    a = ap.parse_args(argv)
    handler = {"estado": cmd_estado, "bloqueos": cmd_bloqueos, "reglas": cmd_reglas, "incidentes": cmd_incidentes,
               "vigilar": cmd_vigilar, "desbloquear": cmd_desbloquear, "feed-agregar": cmd_feed_agregar,
               "feed-quitar": cmd_feed_quitar}[a.cmd]
    try:
        return handler(a)
    except OSError as exc:
        print(f"No se pudo conectar: {exc}. Revisar que sdn-r5 este activo (systemctl status sdn-r5).")
        return 1


if __name__ == "__main__":
    sys.exit(main())
