"""Medición de tráfico en la maqueta (VM app, usuario ubuntu, sin sudo; solo lee contadores).

  python3 medir_vnrt.py leer --out t0.json
  python3 medir_vnrt.py calcular t0.json t1.json --inventario inventario_g2.json --out resultado.json
  python3 medir_vnrt.py ventana --segundos 30 --inventario inventario_g2.json --out resultado.json
  python3 medir_vnrt.py serie --segundos 130 --periodo 2 --tau 10 --host h1 --sentido recibe           --inventario inventario_g2.json --out serie.json --crudo lecturas.json
  python3 medir_vnrt.py comparar serie.json --umbral 300000 --ventana rafaga:20:58           --ventana sostenida:60:120 --out comparacion.json

`leer` guarda una lectura de todos los switches; `calcular` obtiene la tasa por host entre dos
lecturas; `ventana` hace ambas cosas separadas por N segundos. `serie` lee cada `periodo` segundos y
guarda, para un host y un sentido, la tasa directa de cada intervalo (P0) y la suavizada con EWMA
(P1); `comparar` resume P0 y P1 frente a un mismo umbral en cada ventana (segundos desde el inicio).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from medicion import (PortSample, Point, aggregate, compare, compute_rate, ewma_series,  # noqa: E402
                      load_inventory, read_snapshot)

FL = "http://127.0.0.1:8080"
DPIDS = [f"00:00:00:00:00:00:00:0{i}" for i in range(1, 6)]


def snapshot_dict(base_url: str) -> dict:
    snap = read_snapshot(base_url, DPIDS)
    return {"leido_en": datetime.now(timezone.utc).isoformat(), "errores": snap.errors,
            "rechazados": snap.rejected, "muestras": [asdict(s) for s in snap.samples.values()]}


def calculate(s0: dict, s1: dict, inventory_path: str) -> dict:
    inv = load_inventory(inventory_path)
    t0 = {(m["dpid"], m["port"]): PortSample(**m) for m in s0["muestras"]}
    t1 = {(m["dpid"], m["port"]): PortSample(**m) for m in s1["muestras"]}
    rates = [compute_rate(t0[k], t1[k]) for k in sorted(set(t0) & set(t1))]
    agg = aggregate(rates, inv)
    hosts = {h: {"puerto": f"sw{t.port[0][-1]} p{t.port[1]}", "envia_bps": t.sends_bps, "recibe_bps": t.receives_bps,
                 "envia_bytes": t.sends_bytes, "recibe_bytes": t.receives_bytes, "estado": t.status}
             for h, t in sorted(agg.hosts.items())}
    return {"inicio": s0["leido_en"], "fin": s1["leido_en"],
            "intervalo_s": next((r.interval_s for r in rates if r.valid), None),
            "hosts": hosts, "ingreso_red_bytes": agg.ingress_bytes, "suma_ingenua_rx_bytes": agg.naive_rx_bytes,
            "factor_doble_conteo": agg.double_count_factor, "completo": agg.complete,
            "ignorados": [{"dpid": d, "puerto": p, "rol": r} for d, p, r in agg.ignored],
            "estados": sorted({r.status for r in rates}),
            "errores": {**s0.get("errores", {}), **s1.get("errores", {})}}


def host_rate(result: dict, host: str, direction: str):
    """bit/s del host en un resultado de `calculate`; None si no hubo tasa válida."""
    h = result["hosts"].get(host)
    if not h or h.get("estado") not in ("ok", "desborde"):
        return None
    return h["recibe_bps" if direction == "recibe" else "envia_bps"]


def series_from_snapshots(snapshots: list, times: list, inventory_path: str, host: str,
                          direction: str, tau: float) -> list:
    """P0 y P1 de un host a partir de lecturas sucesivas; times[i] es el segundo de la lectura i."""
    samples = []
    for i in range(1, len(snapshots)):
        res = calculate(snapshots[i - 1], snapshots[i], inventory_path)
        samples.append((times[i], res["intervalo_s"] or 0.0, host_rate(res, host, direction)))
    return ewma_series(samples, tau)


def run_series(base_url: str, inventory_path: str, host: str, direction: str, seconds: float,
               period: float, tau: float, clock=time.monotonic, sleep=time.sleep) -> dict:
    start, start_utc = clock(), datetime.now(timezone.utc).isoformat()
    snapshots, times = [snapshot_dict(base_url)], [0.0]
    for i in range(1, int(seconds // period) + 1):
        delay = start + i * period - clock()
        if delay > 0:
            sleep(delay)
        snapshots.append(snapshot_dict(base_url))
        times.append(round(clock() - start, 3))
    points = series_from_snapshots(snapshots, times, inventory_path, host, direction, tau)
    errors = sum(len(s["errores"]) for s in snapshots)
    return {"inicio": start_utc, "host": host, "sentido": direction, "periodo_s": period, "tau_s": tau,
            "lecturas": len(snapshots), "errores_switch": errors,
            "puntos": [{"t": p.t, "dt": p.dt, "p0_bps": p.p0, "p1_bps": p.p1, "estado": p.status}
                       for p in points]}, snapshots


def compare_windows(series: dict, umbral: float, windows: list) -> dict:
    points = [Point(p["t"], p["dt"], p["p0_bps"], p["p1_bps"], p["estado"]) for p in series["puntos"]]
    out = {"umbral_bps": umbral, "tau_s": series["tau_s"], "host": series["host"],
           "sentido": series["sentido"], "ventanas": {}}
    for name, start, end in windows:
        c = compare(points, umbral, start, end)
        out["ventanas"][name] = {"desde_s": start, "hasta_s": end, **asdict(c), "alerta_p0": c.alerta_p0,
                                 "alerta_p1": c.alerta_p1, "atenuacion": c.atenuacion,
                                 "retraso_p1_s": c.retraso_p1}
    return out


def _window(text: str):
    name, start, end = text.split(":")
    return name, float(start), float(end)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Medición de tráfico por contadores OpenFlow")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("leer"); p.add_argument("--out", required=True); p.add_argument("--floodlight", default=FL)
    p = sub.add_parser("calcular"); p.add_argument("t0"); p.add_argument("t1")
    p.add_argument("--inventario", required=True); p.add_argument("--out", required=True)
    p = sub.add_parser("ventana"); p.add_argument("--segundos", type=float, default=30)
    p.add_argument("--inventario", required=True); p.add_argument("--out", required=True)
    p.add_argument("--floodlight", default=FL)
    p = sub.add_parser("serie"); p.add_argument("--segundos", type=float, default=130)
    p.add_argument("--periodo", type=float, default=2); p.add_argument("--tau", type=float, default=10)
    p.add_argument("--host", default="h1"); p.add_argument("--sentido", choices=("envia", "recibe"), default="recibe")
    p.add_argument("--inventario", required=True); p.add_argument("--out", required=True)
    p.add_argument("--crudo"); p.add_argument("--floodlight", default=FL)
    p = sub.add_parser("comparar"); p.add_argument("serie"); p.add_argument("--umbral", type=float, required=True)
    p.add_argument("--ventana", type=_window, action="append", required=True); p.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "serie":
        series, snapshots = run_series(a.floodlight, a.inventario, a.host, a.sentido, a.segundos, a.periodo, a.tau)
        Path(a.out).write_text(json.dumps(series, indent=1, ensure_ascii=False), encoding="utf-8")
        if a.crudo:
            Path(a.crudo).write_text(json.dumps(snapshots), encoding="utf-8")
        print(json.dumps({k: series[k] for k in ("inicio", "lecturas", "errores_switch")}))
        return 0
    if a.cmd == "comparar":
        series = json.loads(Path(a.serie).read_text(encoding="utf-8"))
        result = compare_windows(series, a.umbral, a.ventana)
        Path(a.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if a.cmd == "leer":
        Path(a.out).write_text(json.dumps(snapshot_dict(a.floodlight), indent=1), encoding="utf-8")
        print(json.dumps({"lectura": a.out}))
        return 0
    if a.cmd == "calcular":
        s0, s1 = (json.loads(Path(x).read_text(encoding="utf-8")) for x in (a.t0, a.t1))
    else:
        s0 = snapshot_dict(a.floodlight)
        time.sleep(a.segundos)
        s1 = snapshot_dict(a.floodlight)
    result = calculate(s0, s1, a.inventario)
    Path(a.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("intervalo_s", "ingreso_red_bytes", "suma_ingenua_rx_bytes",
                                             "factor_doble_conteo", "completo", "errores")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
