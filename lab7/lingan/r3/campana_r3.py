"""Campaña de corridas etiquetadas de R3 en el VNRT (solo SSH con llave, sin sudo).

Lanza ataques reales (escaneo de puertos, barrido TCP e ICMP) y tráfico legítimo
desde h1-h5, registra la bitácora de incidentes del receptor en servicio, las
reglas de prioridad 30000 en sw2/sw3 y el consumo de CPU/RAM de P03.

Uso:  python campana_r3.py <carpeta_salida> [--carga]
"""
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

GW = "10.20.12.231"
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15"]
PORT = {"ctl": 5800, "ids": 5808, "app": 5810, "h1": 5811, "h2": 5812, "h3": 5813, "h4": 5814, "h5": 5815}
IP = {"h1": "192.168.10.1", "h2": "192.168.10.2", "h3": "192.168.10.3",
      "h4": "192.168.10.102", "h5": "192.168.10.101", "portal": "192.168.10.10", "gw": "192.168.10.254"}

AGENTE = r'''
import concurrent.futures as cf, json, socket, ssl, subprocess, sys, time, urllib.request
modo, args = sys.argv[1], sys.argv[2:]
ctx = ssl._create_unverified_context()
def tcp(ip, p, to=1.0):
    s = socket.socket(); s.settimeout(to)
    try: return s.connect_ex((ip, p))
    except Exception as e: return str(e)
    finally: s.close()
def portal(_=None):
    try:
        with urllib.request.urlopen("https://192.168.10.10/", context=ctx, timeout=5) as r: return r.status
    except Exception as e: return type(e).__name__
t0 = time.time(); r = {}
if modo == "escaneo":
    ip, base, n = args[0], int(args[1]), int(args[2])
    with cf.ThreadPoolExecutor(40) as ex: res = list(ex.map(lambda p: tcp(ip, p), range(base, base + n)))
    r = {"destino": ip, "puertos": [base, base + n - 1], "intentos": n, "abiertos": sum(c == 0 for c in res)}
elif modo == "barrido":
    ips, puerto = args[0].split(","), int(args[1])
    with cf.ThreadPoolExecutor(10) as ex: res = list(ex.map(lambda i: tcp(i, puerto), ips))
    r = {"destinos": ips, "puerto": puerto, "respuestas": dict(zip(ips, res))}
elif modo == "ping":
    ips = args[0].split(",")
    ps = [subprocess.Popen(["ping", "-c1", "-W1", i], stdout=subprocess.DEVNULL) for i in ips]
    r = {"destinos": ips, "rc": dict(zip(ips, [p.wait() for p in ps]))}
elif modo == "portal":
    n, pausa, conc = int(args[0]), float(args[1]), int(args[2])
    codigos = []
    with cf.ThreadPoolExecutor(conc) as ex:
        for i in range(0, n, conc):
            codigos += list(ex.map(portal, range(min(conc, n - i))))
            time.sleep(pausa)
    r = {"solicitudes": n, "http_200": codigos.count(200), "otros": [c for c in codigos if c != 200][:10]}
elif modo == "mixto":
    n = int(args[0]); filas = []
    for _ in range(n):
        filas.append([portal(), tcp("192.168.10.101", 443, 2), tcp("192.168.10.102", 443, 2)])
        time.sleep(2)
    r = {"ciclos": n, "portal_200": sum(f[0] == 200 for f in filas), "lms_notas_rc": filas[0][1:]}
r.update(t_inicio=t0, t_fin=time.time()); print(json.dumps(r))
'''

SONDEO_SW = r'''
import json, sys, time, urllib.request
fin = time.time() + float(sys.argv[1])
while time.time() < fin:
    t = time.time()
    for dpid in ("00:00:00:00:00:00:00:02", "00:00:00:00:00:00:00:03"):
        try:
            d = json.load(urllib.request.urlopen(f"http://127.0.0.1:8080/wm/core/switch/{dpid}/flow/json", timeout=2))
            fl = [f for f in d.get("flows", []) if f.get("priority") == "30000"]
        except Exception as e:
            fl = [{"error": str(e)}]
        print(json.dumps({"t": t, "switch": dpid[-2:], "reglas": fl}), flush=True)
    time.sleep(max(0, 1 - (time.time() - t)))
'''

RECURSOS = r'''
import json, os, subprocess, sys, time
units = sys.argv[2].split(",")
pids = {u: subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", u], capture_output=True, text=True).stdout.strip() for u in units}
hz = os.sysconf("SC_CLK_TCK"); prev = {}
fin = time.time() + float(sys.argv[1])
while time.time() < fin:
    t = time.time(); fila = {"t": t}
    for u, pid in pids.items():
        try:
            st = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
            cpu = (int(st[11]) + int(st[12])) / hz
            rss = [l for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS")][0].split()[1]
            pc = None if u not in prev else round(100 * (cpu - prev[u][0]) / (t - prev[u][1]), 1)
            prev[u] = (cpu, t); fila[u] = {"cpu_pct": pc, "rss_kib": int(rss)}
        except Exception as e:
            fila[u] = {"error": type(e).__name__}
    print(json.dumps(fila), flush=True); time.sleep(2)
'''


def ssh(nodo, comando, entrada=None, timeout=120):
    p = subprocess.run(SSH + ["-p", str(PORT[nodo]), f"ubuntu@{GW}", comando], input=entrada,
                       capture_output=True, text=True, timeout=timeout)
    return p.stdout, p.stderr


def desfase(nodo):
    """Desfase del reloj remoto respecto al local (s), por el punto medio de una consulta."""
    mejores = []
    for _ in range(3):
        a = time.time(); out, _ = ssh(nodo, "python3 -c 'import time;print(time.time())'"); b = time.time()
        mejores.append((b - a, float(out) - (a + b) / 2))
    return min(mejores)[1]


def fondo(nodo, script, args, destino):
    f = destino.open("w", encoding="utf-8")
    p = subprocess.Popen(SSH + ["-p", str(PORT[nodo]), f"ubuntu@{GW}", "python3 - " + args],
                         stdin=subprocess.PIPE, stdout=f, stderr=subprocess.STDOUT, text=True)
    p.stdin.write(script); p.stdin.close()
    return p, f


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1e6):06d}Z"


CORRIDAS = [
    # id, tipo, amenaza, nodo, modo, args, ventana_s
    ("L1", "legitima", None, "h1", "portal", "15 1 1", 35),
    ("P1", "positiva", "escaneo_puertos", "h1", "escaneo", f"{IP['h5']} 8080 40", 35),
    ("L2", "legitima", None, "h2", "portal", "15 1 1", 35),
    ("P2", "positiva", "escaneo_puertos", "h2", "escaneo", f"{IP['h4']} 9000 40", 35),
    ("L3", "legitima", None, "h3", "portal", "15 1 1", 35),
    ("P3", "positiva", "escaneo_puertos", "h3", "escaneo", f"{IP['h4']} 9100 40", 35),
    ("P4", "positiva", "escaneo_puertos", "h4", "escaneo", f"{IP['h1']} 9200 40", 35),
    ("L4", "legitima", None, "h1", "mixto", "8", 35),
    ("P5", "positiva", "barrido_hosts", "h5", "barrido", f"{IP['h1']},{IP['h2']},{IP['h3']},{IP['gw']} 443", 35),
    ("P6", "positiva", "barrido_hosts", "h5", "ping", f"{IP['h1']},{IP['h2']},{IP['h3']},{IP['gw']}", 35),
    ("L5", "legitima", None, "h2", "portal", "100 0.5 5", 35),
    ("P7", "positiva", "escaneo_puertos", "h1", "escaneo", f"{IP['h4']} 9300 40", 70),
    ("L6", "legitima", None, "h3", "portal", "15 1 1", 35),
    ("B1", "umbral", "escaneo_puertos", "h2", "escaneo", f"{IP['h5']} 9400 19", 35),
    ("B2", "umbral", "escaneo_puertos", "h2", "escaneo", f"{IP['h5']} 9500 20", 35),
]


def main():
    salida = Path(sys.argv[1]); salida.mkdir(parents=True, exist_ok=True)
    total = sum(c[-1] for c in CORRIDAS) + 120
    offsets = {n: round(desfase(n), 3) for n in ("app", "ids", "h1", "h2", "h3", "h4", "h5")}
    (salida / "desfases_reloj.json").write_text(json.dumps(offsets, indent=1))
    print("desfases", offsets, flush=True)

    inc_f = (salida / "incidentes_crudos.jsonl").open("w", encoding="utf-8")
    inc = subprocess.Popen(SSH + ["-p", "5810", f"ubuntu@{GW}",
                                  f"timeout {total} tail -n0 -F /var/lib/sdn-p03/receiver/r3/incidentes.jsonl"],
                           stdout=inc_f, stderr=subprocess.DEVNULL, text=True)
    procesos = [(inc, inc_f),
                fondo("ctl", SONDEO_SW, str(total), salida / "reglas_sw2_sw3.jsonl"),
                fondo("app", RECURSOS, f"{total} sdn-p03-events", salida / "recursos_app.jsonl"),
                fondo("ids", RECURSOS, f"{total} sdn-p03-ids,sdn-p03-collector", salida / "recursos_ids.jsonl")]
    time.sleep(5)

    corridas, umbral, detalle = [], [], []
    for cid, tipo, amenaza, nodo, modo, args, ventana in CORRIDAS:
        t_lanzado = time.time()
        out, err = ssh(nodo, f"python3 - {modo} {args}", entrada=AGENTE, timeout=ventana + 60)
        try:
            r = json.loads(out.strip().splitlines()[-1])
        except Exception:
            r = {"error": (out + err)[-400:]}
        off = offsets[nodo]
        inicio = r.get("t_inicio", t_lanzado + off) - off   # en reloj local (sincronizado con IDS/app)
        fin = inicio + ventana
        # Continuidad: el portal desde un host de sw2 que no es el atacante.
        testigo = next(h for h in ("h1", "h2", "h3") if h != nodo)
        cont, _ = ssh(testigo, "curl -sk -m5 -o /dev/null -w '%{http_code}' https://192.168.10.10/")
        fila = {"id_corrida": cid, "tipo": tipo, "amenaza": amenaza, "origen": nodo, "modo": modo, "args": args,
                "inicio": iso(inicio), "fin": iso(fin), "resultado_agente": r,
                "continuidad": {"testigo": testigo, "portal_http": cont.strip()}}
        detalle.append(fila); print(cid, json.dumps(fila, ensure_ascii=False)[:300], flush=True)
        espera = fin - time.time()
        if espera > 0:
            time.sleep(espera)

    time.sleep(10)
    for p, f in procesos:
        p.terminate()
        try: p.wait(10)
        except subprocess.TimeoutExpired: p.kill()
        f.close()
    (salida / "corridas_detalle.json").write_text(json.dumps(detalle, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
