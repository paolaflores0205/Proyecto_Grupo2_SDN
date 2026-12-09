"""Chequeo previo a la demo del G2 (solo lectura, sin credenciales ni sudo). Tarda ~30 s.

Revisa por SSH, en paralelo:
- VMs alcanzables, steal de CPU, velocidad de CPU, NTP y disco;
- servicios de app, IDS y controlador;
- portal desde h1, h2 y h3 (formulario + CSRF, /health) y LMS bloqueado sin sesión;
- Floodlight: 5 switches conectados, reglas de R3 (prioridad 30000) pegadas en sw2/sw3 y bloqueos de R5;
- modo de R3 «todos a uno» y salud de R5.

Uso: python verificar_antes_demo.py   (código de salida 0 = todo OK, 1 = hay avisos, 2 = hay fallas)
"""
from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "r3"))
from campana_r3 import ssh  # noqa: E402

SERVICIOS = {
    "app": ["sdn-portal", "sdn-r1", "mysql", "kea-dhcp4-server", "sdn-rest-tunnel", "sdn-p03-events", "sdn-r4", "sdn-r5"],
    "ids": ["suricata", "sdn-p03-ids", "sdn-p03-collector", "sdn-r5-collector"],
    "ctl": ["sdn-floodlight", "sdn-p03-proxy"],
}
NODOS = ["ctl", "ids", "app", "h1", "h2", "h3", "h4", "h5"]

BASE = r'''
import json, os, shutil, subprocess, sys, time
srv = [s for s in sys.argv[1].split(",") if s]
r = lambda: list(map(int, open("/proc/stat").readline().split()[1:]))
a = r(); time.sleep(3); b = r(); d = [y - x for x, y in zip(a, b)]
t = time.time(); sum(range(3000000)); bench = time.time() - t
act = {s: subprocess.run(["systemctl", "is-active", s], capture_output=True, text=True).stdout.strip() for s in srv}
ntp = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], capture_output=True, text=True).stdout.strip()
du = shutil.disk_usage("/")
out = {"steal": round(100 * d[7] / sum(d)), "bench_s": round(bench, 3), "servicios": act, "ntp": ntp,
       "disco_pct": round(100 * du.used / du.total)}
extra = sys.argv[2] if len(sys.argv) > 2 else ""
if extra == "cliente":
    import http.client, re, socket, ssl
    ctx = ssl._create_unverified_context()
    def get(ruta, to):
        t = time.time(); c = http.client.HTTPSConnection("192.168.10.10", 443, context=ctx, timeout=to)
        try:
            c.request("GET", ruta); x = c.getresponse(); body = x.read().decode("utf-8", "replace")
            return x.status, round(time.time() - t, 2), body
        except Exception as e:
            return 0, round(time.time() - t, 2), type(e).__name__
        finally:
            c.close()
    st, sec, body = get("/", 10); out["portal_form"] = [st, sec, bool(re.search(r'name="csrf"', body))]
    st, sec, _ = get("/health", 30); out["portal_health"] = [st, sec]
    try:
        socket.create_connection(("192.168.10.101", 443), timeout=1).close(); out["lms_sin_sesion"] = "accesible"
    except Exception:
        out["lms_sin_sesion"] = "bloqueado"
elif extra == "ctl":
    import urllib.request
    api = lambda p: json.load(urllib.request.urlopen("http://127.0.0.1:8080" + p, timeout=5))
    try:
        out["switches"] = len(api("/wm/core/controller/switches/json"))
        reglas = {}
        for sw, dpid, pr in (("sw2", "02", "30000"), ("sw3", "03", "30000"), ("sw5", "05", "32000")):
            fl = api(f"/wm/core/switch/00:00:00:00:00:00:00:{dpid}/flow/json").get("flows", [])
            reglas[sw] = sum(str(f.get("priority")) == pr for f in fl)
        out["reglas"] = reglas
    except Exception as e:
        out["error_floodlight"] = type(e).__name__
elif extra == "app":
    try:
        c = json.load(open("/etc/sdn-p03/receiver.json"))["r3"]; out["r3"] = {"modo": c.get("mode"), "fanin": c.get("fanin")}
    except Exception as e:
        out["r3"] = {"error": type(e).__name__}
    try:
        import urllib.request
        h = json.load(urllib.request.urlopen("http://127.0.0.1:9451/r5/health", timeout=5))
        out["r5"] = {"bloqueos": h.get("active_blocks"), "floodlight_ok": h.get("floodlight", {}).get("ok")}
    except Exception as e:
        out["r5"] = {"error": type(e).__name__}
print(json.dumps(out))
'''


def revisar(nodo: str, res: dict) -> None:
    extra = {"h1": "cliente", "h2": "cliente", "h3": "cliente", "ctl": "ctl", "app": "app"}.get(nodo, "")
    try:
        out, err = ssh(nodo, f"python3 - {','.join(SERVICIOS.get(nodo, [])) or ','} {extra}", BASE, timeout=90)
        res[nodo] = json.loads(out.strip().splitlines()[-1])
    except Exception as e:  # noqa: BLE001
        res[nodo] = {"error": f"{type(e).__name__}"}


def evaluar(res: dict) -> list[tuple[str, str, str]]:
    filas = []

    def fila(nivel, que, detalle):
        filas.append((nivel, que, detalle))

    for n in NODOS:
        r = res.get(n, {})
        if "error" in r:
            fila("FALLA", f"{n}: SSH", r["error"]); continue
        st, b = r["steal"], r["bench_s"]
        nivel = "FALLA" if st > 45 or b > 1.5 else "AVISO" if st > 30 or b > 0.5 else "OK"
        fila(nivel, f"{n}: CPU", f"steal {st} %, prueba de CPU {b} s (normal ~0,1 s)")
        if r["ntp"] != "yes":
            fila("AVISO", f"{n}: reloj", "NTP no sincronizado")
        if r["disco_pct"] > 85:
            fila("AVISO", f"{n}: disco", f"{r['disco_pct']} % usado")
        caidos = [s for s, e in r["servicios"].items() if e != "active"]
        if r["servicios"]:
            fila("FALLA" if caidos else "OK", f"{n}: servicios",
                 ("caídos: " + ", ".join(caidos)) if caidos else f"{len(r['servicios'])} activos")
        if "portal_form" in r:
            st, sec, csrf = r["portal_form"]
            fila("OK" if st == 200 and csrf else "FALLA", f"{n}: portal", f"formulario {st} en {sec} s, CSRF {'sí' if csrf else 'no'}")
            st, sec = r["portal_health"]
            fila("FALLA" if st != 200 else "AVISO" if sec > 3 else "OK", f"{n}: /health",
                 f"{st} en {sec} s (incluye sincronizar las reglas de R1)")
            fila("OK" if r["lms_sin_sesion"] == "bloqueado" else "FALLA", f"{n}: LMS sin sesión", r["lms_sin_sesion"])
    c = res.get("ctl", {})
    if "switches" in c:
        fila("OK" if c["switches"] == 5 else "FALLA", "Floodlight", f"{c['switches']}/5 switches conectados")
        rg = c["reglas"]
        fila("OK" if rg["sw2"] + rg["sw3"] == 0 else "AVISO", "R3: reglas activas",
             f"sw2 {rg['sw2']}, sw3 {rg['sw3']} (prioridad 30000; deberían ser 0 antes de la demo)")
        fila("OK" if rg["sw5"] == 0 else "AVISO", "R5: reglas en sw5", f"{rg['sw5']} (prioridad 32000)")
    elif "error_floodlight" in c:
        fila("FALLA", "Floodlight", c["error_floodlight"])
    a = res.get("app", {})
    if "r3" in a and "error" not in a["r3"]:
        f = a["r3"].get("fanin") or {}
        fila("OK", "R3: modo", f"{a['r3'].get('modo')}; «todos a uno» "
             + ("ausente" if not f else "en observación" if f.get("alert_only") else "en bloqueo"))
    if "r5" in a and "error" not in a["r5"]:
        fila("OK" if a["r5"]["floodlight_ok"] else "FALLA", "R5: salud", f"{a['r5']['bloqueos']} bloqueos activos, Floodlight ok={a['r5']['floodlight_ok']}")
    return filas


def main() -> int:
    t0 = time.time(); res: dict = {}
    hilos = [threading.Thread(target=revisar, args=(n, res)) for n in NODOS]
    [h.start() for h in hilos]
    [h.join() for h in hilos]
    filas = evaluar(res)
    ancho = max(len(f[1]) for f in filas)
    for nivel, que, det in filas:
        print(f"[{nivel:5}] {que:{ancho}}  {det}")
    peor = 2 if any(f[0] == "FALLA" for f in filas) else 1 if any(f[0] == "AVISO" for f in filas) else 0
    print(f"\nResultado: {['TODO OK', 'HAY AVISOS', 'HAY FALLAS'][peor]} ({round(time.time() - t0)} s)")
    carpeta = Path(__file__).resolve().parent / "chequeos_demo"
    carpeta.mkdir(exist_ok=True)
    (carpeta / time.strftime("chequeo_%Y%m%d_%H%M%S.json", time.gmtime())).write_text(
        json.dumps({"t": time.time(), "crudo": res, "filas": filas}, indent=1, ensure_ascii=False), encoding="utf-8")
    return peor


if __name__ == "__main__":
    sys.exit(main())
