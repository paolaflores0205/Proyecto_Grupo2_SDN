"""Corridas etiquetadas de R3 A3 «todos a uno» en el VNRT (solo SSH con llave, sin sudo).

Varios hosts lanzan a la vez solicitudes HTTPS a un mismo servidor (bots) o a ritmo
de usuario (legítimas). h1-h3 tienen NTP, así que arrancan sincronizados con una
hora absoluta. Registra la bitácora del receptor, las reglas de prioridad 30000 en
sw2/sw3, el portal visto por un testigo y el consumo de CPU/RAM de P03.

Uso:  python campana_fanin.py <carpeta_salida> [--solo C1,N1,...] [--bloqueo]
"""
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

from campana_r3 import GW, IP, PORT, RECURSOS, SONDEO_SW, SSH, desfase, fondo, iso, ssh

PORTAL = "https://192.168.10.10/"
LMS = "https://192.168.10.101/"

AGENTE = r'''
import concurrent.futures as cf, json, ssl, sys, time, urllib.request
modo, args = sys.argv[1], sys.argv[2:]
ctx = ssl._create_unverified_context()
def get(url, to):
    t = time.time()
    try:
        with urllib.request.urlopen(url, context=ctx, timeout=to) as r: c = r.status
    except urllib.error.HTTPError as e: c = e.code
    except Exception as e: c = type(e).__name__
    return [round(t, 3), c]
arranque = float(args[0])
while time.time() < arranque: time.sleep(0.005)
t0 = time.time()
if modo == "rafaga":
    # n solicitudes repartidas de forma uniforme en dur segundos (una conexion TCP por solicitud).
    url, n, dur = args[1], int(args[2]), float(args[3])
    def una(i):
        espera = t0 + i * dur / n - time.time()
        if espera > 0: time.sleep(espera)
        return get(url, 3)
    with cf.ThreadPoolExecutor(16) as ex: filas = list(ex.map(una, range(n)))
elif modo == "testigo":
    url, dur, paso = args[1], float(args[2]), float(args[3])
    filas = []
    while time.time() < t0 + dur:
        filas.append(get(url, 1.5))
        time.sleep(max(0, paso - (time.time() - filas[-1][0])))
codigos = [c for _, c in filas]
print(json.dumps({"modo": modo, "url": url, "solicitudes": len(filas), "http_200": codigos.count(200),
                  "otros": sorted({str(c) for c in codigos if c != 200}), "filas": filas,
                  "t_inicio": t0, "t_fin": time.time()}))
'''

# id, tipo, amenaza esperada, participantes {host: (url, n, dur_s)}, testigo, ventana_s
# Entre corridas al mismo destino pasan más de 60 s (ventana de incorporación) para que
# cada incidente quede en una sola corrida.
CORRIDAS = [
    ("N1", "legitima", None, {"h1": (PORTAL, 10, 10), "h2": (PORTAL, 10, 10), "h3": (PORTAL, 10, 10)}, None, 40),
    ("N2", "legitima", None, {"h2": (PORTAL, 60, 10)}, "h1", 40),
    ("N3", "legitima", None, {"h1": (PORTAL, 20, 10), "h2": (PORTAL, 20, 10)}, "h3", 40),
    ("B1", "umbral", None, {"h2": (PORTAL, 29, 5), "h3": (PORTAL, 29, 5)}, "h1", 40),
    ("B2", "umbral", "ataque_coordinado", {"h2": (PORTAL, 30, 5), "h3": (PORTAL, 30, 5)}, "h1", 75),
    ("C3", "positiva", "ataque_coordinado", {"h1": (LMS, 40, 5), "h3": (LMS, 40, 5)}, "h2", 75),
    ("C1", "positiva", "ataque_coordinado", {"h2": (PORTAL, 40, 5), "h3": (PORTAL, 40, 5)}, "h1", 75),
    ("C2", "positiva", "ataque_coordinado", {"h1": (PORTAL, 40, 5), "h2": (PORTAL, 40, 5), "h3": (PORTAL, 40, 5)}, None, 75),
]
# CAP: usuarios a ritmo real (1,5 solicitudes/s c/u durante 120 s) y, a los 60 s, bots h2 + h3.
CAP = ("CAP", "positiva", "ataque_coordinado", 120, 60, {"h2": (PORTAL, 40, 5), "h3": (PORTAL, 40, 5)})


def lanzar(nodo, modo, arranque, args, destino, clave):
    out, err = ssh(nodo, f"python3 - {modo} {arranque:.3f} {args}", entrada=AGENTE, timeout=300)
    try:
        destino[clave] = json.loads(out.strip().splitlines()[-1])
    except Exception:
        destino[clave] = {"error": (out + err)[-400:]}


def corrida(cid, tipo, amenaza, plan, testigo, ventana, offsets, extra=None):
    """Arranca a la vez a los participantes (y al testigo) y espera la ventana completa."""
    t_lanzado = time.time()
    inicio = t_lanzado + 4                      # reloj local; cada host recibe su hora equivalente
    hilos, res = [], {}
    tareas = [(h, "rafaga", 0, f"{u} {n} {d}", h) for h, (u, n, d) in plan.items()]
    if testigo:
        tareas.append((testigo, "testigo", 0, f"{PORTAL} {ventana - 10} 2", "testigo_" + testigo))
    tareas += extra or []
    for nodo, modo, retraso, args, clave in tareas:
        arranque = inicio + retraso + offsets[nodo]
        h = threading.Thread(target=lanzar, args=(nodo, modo, arranque, args, res, clave))
        h.start(); hilos.append(h)
    for h in hilos:
        h.join()
    # Inicio en reloj NTP (h1-h3): el primer arranque real reportado por los participantes.
    t0 = min((r["t_inicio"] for k, r in res.items() if "t_inicio" in r and not k.startswith("testigo")),
             default=inicio + offsets["ids"])
    fila = {"id_corrida": cid, "tipo": tipo, "amenaza": amenaza, "origenes": sorted(plan),
            "plan": {h: {"url": u, "solicitudes": n, "duracion_s": d} for h, (u, n, d) in plan.items()},
            "inicio": iso(t0), "fin": iso(t0 + ventana), "resultado_agentes": res}
    resumen = {k: (r.get("solicitudes"), r.get("http_200"), r.get("otros")) for k, r in res.items()}
    print(cid, fila["inicio"], json.dumps(resumen, ensure_ascii=False), flush=True)
    espera = inicio + ventana - time.time()
    if espera > 0:
        time.sleep(espera)
    return fila


def main():
    salida = Path(sys.argv[1]); salida.mkdir(parents=True, exist_ok=True)
    solo = set(sys.argv[sys.argv.index("--solo") + 1].split(",")) if "--solo" in sys.argv else None
    corridas = [c for c in CORRIDAS if not solo or c[0] in solo]
    if "--bloqueo" in sys.argv:
        # Con bloqueo hay escalamiento (hasta 120 s): tras C2 se espera a que venzan las reglas
        # para que el tráfico de usuario de CAP empiece sin bloqueos previos.
        corridas = [c[:-1] + (150,) if c[0] == "C2" else c for c in corridas]
    con_cap = not solo or "CAP" in solo
    total = sum(c[-1] for c in corridas) + (CAP[3] + 30 if con_cap else 0) + 90
    offsets = {n: round(desfase(n), 3) for n in ("app", "ids", "h1", "h2", "h3")}
    (salida / "desfases_reloj.json").write_text(json.dumps(offsets, indent=1))
    print("desfases", offsets, flush=True)

    inc_f = (salida / "incidentes_crudos.jsonl").open("w", encoding="utf-8")
    inc = subprocess.Popen(SSH + ["-p", str(PORT["app"]), f"ubuntu@{GW}",
                                  f"timeout {total} tail -n0 -F /var/lib/sdn-p03/receiver/r3/incidentes.jsonl"],
                           stdout=inc_f, stderr=subprocess.DEVNULL, text=True)
    procesos = [(inc, inc_f),
                fondo("ctl", SONDEO_SW, str(total), salida / "reglas_sw2_sw3.jsonl"),
                fondo("app", RECURSOS, f"{total} sdn-p03-events", salida / "recursos_app.jsonl"),
                fondo("ids", RECURSOS, f"{total} sdn-p03-ids,sdn-p03-collector", salida / "recursos_ids.jsonl")]
    time.sleep(5)

    detalle = [corrida(*c, offsets) for c in corridas]
    if con_cap:
        cid, tipo, amenaza, dur, retraso, bots = CAP
        usuarios = {h: (PORTAL, int(dur * 1.5), dur) for h in ("h1", "h2", "h3")}
        extra = [(h, "rafaga", retraso, f"{u} {n} {d}", "bot_" + h) for h, (u, n, d) in bots.items()]
        fila = corrida(cid, tipo, amenaza, usuarios, None, dur + 20, offsets, extra)
        fila["bots"] = {"origenes": sorted(bots), "retraso_s": retraso,
                        "plan": {h: {"url": u, "solicitudes": n, "duracion_s": d} for h, (u, n, d) in bots.items()}}
        detalle.append(fila)

    time.sleep(10)
    for p, f in procesos:
        p.terminate()
        try: p.wait(10)
        except subprocess.TimeoutExpired: p.kill()
        f.close()
    (salida / "corridas_detalle.json").write_text(json.dumps(detalle, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
