"""E5 - Cliente en h1: consulta el DNS de prueba y visita sitios por el plano de datos.

Repite R veces:
  control  portal.pucp.test (debe funcionar siempre)
  E5a      rN.descarga.malware.example por DNS -> R5 debe bloquear la IP resuelta (203.0.113.70)
  E5b      http://203.0.113.71 con Host rN.www.c2.test (sin DNS) -> R5 debe bloquear la IP
Al final repite el control para comprobar que no hubo dano colateral.

Uso (como ubuntu, con la ruta de prueba puesta): python3 e5_client.py --reps 10 --out /tmp/e5-cliente.jsonl
"""
from __future__ import annotations

import argparse
import http.client
import json
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e5_dns import build_query, parse_response  # noqa: E402

DNS = ("203.0.113.53", 53)
OUT = None


def now_ms():
    return round(time.time() * 1000, 1)


def emit(**rec):
    line = json.dumps(rec, ensure_ascii=False)
    print(line, flush=True)
    OUT.write(line + "\n")
    OUT.flush()


def resolve(name, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = now_ms()
    try:
        s.sendto(build_query(name), DNS)
        _, rcode, ips = parse_response(s.recv(512))
        return t0, now_ms(), rcode, ips
    except OSError:
        return t0, None, None, []
    finally:
        s.close()


def get(ip, host, timeout=0.5):
    t = now_ms()
    try:
        c = http.client.HTTPConnection(ip, 80, timeout=timeout)
        c.request("GET", "/", headers={"Host": host, "User-Agent": "Mozilla/5.0 (h1 prueba E5)"})
        r = c.getresponse()
        r.read()
        c.close()
        return t, r.status
    except (OSError, http.client.HTTPException):
        return t, None


def until(ip, host, reachable, limit=10.0, step=0.2):
    end, ok_before = time.time() + limit, 0
    while time.time() < end:
        t, st = get(ip, host)
        if (st is not None) == reachable:
            return t, ok_before
        ok_before += st is not None
        time.sleep(step)
    return None, ok_before


def main():
    global OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--out", default="/tmp/e5-cliente.jsonl")
    a = ap.parse_args()
    OUT = open(a.out, "w", encoding="utf-8")
    t0, t1, rc, ips = resolve("portal.pucp.test")
    if not ips:
        emit(fase="error", motivo="El DNS de prueba no responde por el plano de datos", t=t0)
        return
    for rep in range(1, a.reps + 1):
        _, st = get(ips[0], "portal.pucp.test", 2)
        emit(fase="control", rep=rep, http=st)
        name = f"r{rep}.descarga.malware.example"
        q, r, rc, res = resolve(name)
        if not res:
            emit(fase="E5a", rep=rep, dns="sin respuesta")
            continue
        t_block, ok_before = until(res[0], name, reachable=False)
        emit(fase="E5a", rep=rep, nombre=name, ip=res[0], t_dns_enviado=q, t_dns_respuesta=r,
             t_bloqueo_visto=t_block, visitas_antes_del_bloqueo=ok_before, detectado=t_block is not None)
        if t_block:
            until(res[0], name, reachable=True, limit=30)
        time.sleep(1)
        host = f"r{rep}.www.c2.test"
        t_first, st_first = get("203.0.113.71", host, 2)
        t_block, ok_before = until("203.0.113.71", host, reachable=False)
        emit(fase="E5b", rep=rep, host=host, t_primera=t_first, http_primera=st_first,
             t_bloqueo_visto=t_block, visitas_antes_del_bloqueo=ok_before + (st_first is not None),
             detectado=t_block is not None)
        if t_block:
            until("203.0.113.71", host, reachable=True, limit=30)
        time.sleep(1)
    _, st = get(ips[0], "portal.pucp.test", 2)
    emit(fase="control-final", http=st)


if __name__ == "__main__":
    main()
