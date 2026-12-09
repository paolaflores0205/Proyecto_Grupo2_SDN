"""Medición en vivo de R1 (secciones 8.2 y 9.2) desde h1, h2 y h3.

Lo corre Luis en una terminal: pide las cuentas de prueba con getpass. Las contraseñas solo viajan
por la entrada estándar del SSH hacia el agente; nunca se escriben en disco, en logs ni en argumentos.

Fases:
  0. Condiciones: steal de la VM app y /health del portal.
  1. Costos base: handshake TLS, /health (sincronización del adaptador) y scrypt en app.
  2. Latencia: N ciclos completos desde h1 (login -> panel -> primer acceso al LMS -> logout -> corte del LMS),
     con sondeo de las reglas de sesión de h1 en sw2.
  3. Capacidad: h1, h2 y h3 en bucle de login/logout durante D s -> logins/s.
  4. LoginGuard distribuido: 4 fallos desde h1 + 4 desde h2 sobre la cuenta A -> intento correcto -> 429;
     la cuenta B entra desde h3 (si se dio).
  5. Auditoría: log de acceso del portal en la ventana; opcional auth_events con sudo.

Uso: python medicion_r1.py [carpeta_salida] [--ciclos 20] [--capacidad 60]
"""
from __future__ import annotations

import argparse
import getpass
import json
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "r3"))
from campana_r3 import GW, PORT, SSH, iso, ssh  # noqa: E402

AGENTE = r'''
import http.client, json, re, secrets, socket, ssl, sys, time, urllib.parse
PORTAL = "192.168.10.10"; LMS = "192.168.10.101"
CTX = ssl._create_unverified_context()
ms = lambda a, b: round((b - a) * 1000, 2)

class Cliente:
    def __init__(self): self.cookie = None
    def req(self, metodo, ruta, form=None, to=20):
        t = time.time(); c = http.client.HTTPSConnection(PORTAL, 443, context=CTX, timeout=to)
        h = {"Connection": "close"}
        if self.cookie: h["Cookie"] = "sdn_portal=" + self.cookie
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form); h["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            c.request(metodo, ruta, body=data, headers=h); r = c.getresponse(); b = r.read().decode("utf-8", "replace")
            for k, v in r.getheaders():
                if k.lower() == "set-cookie" and v.startswith("sdn_portal="):
                    val = v.split(";")[0].split("=", 1)[1]; self.cookie = val or None
            return {"t": t, "codigo": r.status, "ms": ms(t, time.time()), "loc": r.getheader("Location") or ""}, b
        except Exception as e:
            return {"t": t, "codigo": 0, "ms": ms(t, time.time()), "error": type(e).__name__}, ""
        finally:
            c.close()
    def csrf(self, html):
        m = re.search(r'name="csrf" value="([^"]+)"', html); return m.group(1) if m else ""
    def login(self, user, pwd):
        r0, html = self.req("GET", "/")
        r1, html = self.req("POST", "/login", {"csrf": self.csrf(html), "username": user, "password": pwd})
        return r0, r1
    def logout(self):
        rp, html = self.req("GET", "/panel")
        rl, _ = self.req("POST", "/logout", {"csrf": self.csrf(html)})
        return rp, rl

def lms_ok(to=0.5):
    try:
        s = socket.create_connection((LMS, 443), timeout=to)
        CTX.wrap_socket(s, server_hostname=LMS).close(); return True
    except Exception:
        return False

def esperar(cond, limite):
    t = time.time()
    while time.time() - t < limite:
        if cond(): return ms(t, time.time())
        time.sleep(0.05)
    return None

def handshake(n):
    out = []
    for _ in range(n):
        a = time.time(); s = socket.create_connection((PORTAL, 443), timeout=5); b = time.time()
        CTX.wrap_socket(s, server_hostname=PORTAL).close(); out.append({"tcp_ms": ms(a, b), "tls_ms": ms(b, time.time())})
        time.sleep(0.3)
    return out

def salud(n):
    c = Cliente(); out = []
    for _ in range(n):
        r, _ = c.req("GET", "/health", to=30); out.append(r); time.sleep(1)
    return out

def ciclo(user, pwd, n, pausa):
    out = []
    for i in range(n):
        c = Cliente(); f = {"i": i}
        f["lms_antes"] = lms_ok()
        f["form"], f["login"] = c.login(user, pwd)
        if f["login"]["codigo"] == 303:
            t303 = time.time()
            f["lms_primer_acceso_ms"] = esperar(lms_ok, 10)
            f["panel"], f["logout"] = c.logout(); tlo = time.time()
            f["lms_corte_ms"] = esperar(lambda: not lms_ok(0.3), 40)
            f["t_303"], f["t_logout"] = t303, tlo
        out.append(f); time.sleep(pausa)
    return out

def bucle(user, pwd, dur, max10=0):
    # max10 > 0: como maximo max10 conexiones TCP al portal en cualquier ventana de 10 s,
    # para no cumplir el criterio de R3 "todos a uno" (>= 30 por origen en 10 s) con 3 origenes.
    out = []; fin = time.time() + dur; hechas = []
    while time.time() < fin:
        if max10:
            ahora = time.time(); hechas = [t for t in hechas if ahora - t < 10]
            if len(hechas) + 4 > max10:
                time.sleep(10 - (ahora - hechas[len(hechas) + 4 - max10 - 1]) + 0.05); continue
        t0 = time.time()
        c = Cliente(); _, r = c.login(user, pwd); f = {"login": r}
        n = 2
        if r["codigo"] == 303:
            f["panel"], f["logout"] = c.logout(); n = 4
        hechas += [t0] * n
        out.append(f)
    return out

def fallos(user, n):
    out = []
    for _ in range(n):
        c = Cliente(); _, r = c.login(user, "x-" + secrets.token_urlsafe(18)); out.append(r); time.sleep(0.5)
    return out

def intento(user, pwd):
    c = Cliente(); _, r = c.login(user, pwd); f = {"login": r}
    if r["codigo"] == 303:
        f["panel"], f["logout"] = c.logout()
    return f

def formulario():
    c = Cliente(); r, html = c.req("GET", "/")
    return {"codigo": r["codigo"], "ms": r["ms"], "csrf": bool(c.csrf(html)), "cookie": bool(c.cookie), "lms_sin_sesion": lms_ok()}

tarea = json.loads(sys.stdin.readline())
op = tarea.pop("op")
res = {"handshake": handshake, "salud": salud, "ciclo": ciclo, "bucle": bucle, "fallos": fallos, "intento": intento, "formulario": formulario}[op](**tarea)
print(json.dumps({"op": op, "t_fin": time.time(), "res": res}))
'''

SCRYPT = r'''
import hashlib, json, os, time
out = []
for _ in range(10):
    a = time.time(); hashlib.scrypt(b"x" * 12, salt=os.urandom(16), n=32768, r=8, p=1, maxmem=132 * 32768 * 8); out.append(round((time.time() - a) * 1000, 2))
print(json.dumps(out))
'''

STEAL = r'''
import time
r = lambda: list(map(int, open("/proc/stat").readline().split()[1:]))
a = r(); time.sleep(10); b = r(); d = [y - x for x, y in zip(a, b)]; print(round(100 * d[7] / sum(d)))
'''

SONDEO_SESION = r'''
import json, sys, time, urllib.request
fin = time.time() + float(sys.argv[1])
while time.time() < fin:
    t = time.time()
    try:
        d = json.load(urllib.request.urlopen("http://127.0.0.1:8080/wm/core/switch/00:00:00:00:00:00:00:02/flow/json", timeout=2))
        fl = [f for f in d.get("flows", []) if str(f.get("tableId")) in ("10", "0xa") and str(f.get("priority")) in ("500", "501")]
        h1 = [f for f in fl if "192.168.10.1\"" in json.dumps(f.get("match", {})) or "fa:16:3e:53:96:3e" in json.dumps(f.get("match", {}))]
        print(json.dumps({"t": t, "sesion_t10": len(fl), "sesion_t10_h1": len(h1)}), flush=True)
    except Exception as e:
        print(json.dumps({"t": t, "error": type(e).__name__}), flush=True)
    time.sleep(max(0, 0.5 - (time.time() - t)))
'''


def agente(nodo: str, tarea: dict, timeout: int = 900) -> dict:
    """Ejecuta una tarea en el agente remoto. La tarea (con credenciales) va solo por stdin."""
    p = subprocess.run(SSH + ["-p", str(PORT[nodo]), f"ubuntu@{GW}", "python3 /tmp/agente_r1.py"],
                       input=json.dumps(tarea) + "\n", capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError(f"agente en {nodo} falló: {p.stderr.strip()[-300:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def pct(v, q):
    v = sorted(x for x in v if x is not None)
    if not v:
        return None
    k = (len(v) - 1) * q
    i = int(k)
    return round(v[i] + (v[min(i + 1, len(v) - 1)] - v[i]) * (k - i), 1)


def resumen(v):
    v = [x for x in v if x is not None]
    return {"n": len(v), "mediana": pct(v, 0.5), "p95": pct(v, 0.95), "min": min(v, default=None), "max": max(v, default=None)}


def preguntar_si(texto: str) -> bool:
    return input(texto + " [s/N] ").strip().lower() in ("s", "si", "sí")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("salida", nargs="?", default=time.strftime("medicion_r1_%Y%m%d_%H%M", time.gmtime()))
    ap.add_argument("--ciclos", type=int, default=20)
    ap.add_argument("--capacidad", type=int, default=60)
    ap.add_argument("--max-conexiones", type=int, default=24,
                    help="conexiones al portal por host en 10 s durante la fase 3 (0 = sin límite; R3 actúa desde 30)")
    a = ap.parse_args()
    out = Path(__file__).resolve().parent / a.salida
    out.mkdir(parents=True, exist_ok=True)
    datos: dict = {"inicio": iso(time.time()), "parametros": {"ciclos": a.ciclos, "capacidad_s": a.capacidad, "max_conexiones_10s": a.max_conexiones}}

    print("== Medición R1 (las contraseñas no se muestran ni se guardan) ==")
    print("Cuenta A: una cuenta de prueba ACTIVA con acceso al LMS (p. ej. rol estudiante o docente).")
    print("Al final, la cuenta A quedará bloqueada 15 min por la prueba de LoginGuard.")
    ua = input("Usuario A: ").strip()
    pa = getpass.getpass("Contraseña A: ")
    ub = input("Usuario B (otra cuenta activa, Enter para omitir): ").strip()
    pb = getpass.getpass("Contraseña B: ") if ub else ""

    # 0. Condiciones
    st = int(ssh("app", "python3 -", STEAL, timeout=60)[0].strip() or 999)
    datos["steal_app_pct"] = st
    print(f"Steal de app: {st} % (normal ~17–25 %)")
    if st > 30 and not preguntar_si("El steal está alto y las mediciones saldrían infladas. ¿Continuar igual?"):
        return 2
    for nodo in ("h1", "h2", "h3"):
        ssh(nodo, "cat > /tmp/agente_r1.py", AGENTE)
    for nodo in ("h1", "h2", "h3"):
        f = agente(nodo, {"op": "formulario"})["res"]
        print(f"{nodo}: formulario {f['codigo']}, csrf={f['csrf']}, cookie={f['cookie']}, LMS sin sesión accesible={f['lms_sin_sesion']}")
        if not (f["codigo"] == 200 and f["csrf"] and f["cookie"]):
            print("El agente no obtiene el formulario del portal; se detiene sin usar las cuentas."); return 2
    salud0 = agente("h1", {"op": "salud", "n": 1})["res"][0]
    print(f"/health: {salud0['codigo']} en {salud0['ms']} ms")
    if salud0["codigo"] != 200 and not preguntar_si("El portal no responde 200. ¿Continuar igual?"):
        return 2

    # 1. Costos base
    print("Fase 1: handshake TLS, /health y scrypt...")
    datos["handshake"] = agente("h1", {"op": "handshake", "n": 20})["res"]
    datos["salud"] = agente("h1", {"op": "salud", "n": 10})["res"]
    datos["scrypt_app_ms"] = json.loads(ssh("app", "python3 -", SCRYPT, timeout=600)[0])

    # 2. Latencia con sondeo de reglas de sesión
    print(f"Fase 2: {a.ciclos} ciclos de login/logout desde h1...")
    dur = a.ciclos * 15 + 60
    sonda = subprocess.Popen(SSH + ["-p", str(PORT["ctl"]), f"ubuntu@{GW}", f"python3 - {dur}"],
                             stdin=subprocess.PIPE, stdout=(out / "sondeo_sesion_sw2.jsonl").open("w"), text=True)
    sonda.stdin.write(SONDEO_SESION); sonda.stdin.close()
    time.sleep(2)
    datos["ciclos"] = agente("h1", {"op": "ciclo", "user": ua, "pwd": pa, "n": a.ciclos, "pausa": 2})["res"]
    sonda.terminate()

    # 3. Capacidad
    print(f"Fase 3: capacidad, h1+h2+h3 durante {a.capacidad} s (máx. {a.max_conexiones or 'sin límite de'} conexiones por host en 10 s)...")
    cap: dict = {}

    def correr(nodo):
        cap[nodo] = agente(nodo, {"op": "bucle", "user": ua, "pwd": pa, "dur": a.capacidad, "max10": a.max_conexiones})["res"]

    hilos = [threading.Thread(target=correr, args=(n,)) for n in ("h1", "h2", "h3")]
    [h.start() for h in hilos]
    [h.join() for h in hilos]
    datos["capacidad"] = cap

    # 4. LoginGuard distribuido
    print("Fase 4: LoginGuard distribuido (la cuenta A quedará bloqueada 15 min)...")
    lg = {"t_inicio": time.time()}
    lg["fallos_h1"] = agente("h1", {"op": "fallos", "user": ua, "n": 4})["res"]
    lg["fallos_h2"] = agente("h2", {"op": "fallos", "user": ua, "n": 4})["res"]
    lg["correcta_h2"] = agente("h2", {"op": "intento", "user": ua, "pwd": pa})["res"]
    lg["correcta_h3"] = agente("h3", {"op": "intento", "user": ua, "pwd": pa})["res"]
    if ub:
        lg["cuenta_b_h3"] = agente("h3", {"op": "intento", "user": ub, "pwd": pb})["res"]
    lg["t_fin"] = time.time()
    lg["desbloqueo_estimado"] = iso(lg["t_inicio"] + 900)
    datos["loginguard"] = lg
    pa = pb = ""  # ya no se necesitan

    # 5. Auditoría
    datos["fin"] = iso(time.time())
    desde = datos["inicio"][:19].replace("T", " ")
    log, _ = ssh("app", f"journalctl -u sdn-portal --since '{desde}' --no-pager -o short-iso | grep -E '\"(GET|POST) /(login|logout|panel|health)?'", timeout=120)
    (out / "log_acceso_portal.txt").write_text(log, encoding="utf-8")
    for nodo in ("h1", "h2", "h3"):
        ssh(nodo, "rm -f /tmp/agente_r1.py")
    if preguntar_si("¿Exportar auth_events de la ventana con sudo en app (te pedirá tu contraseña de sudo)?"):
        consulta = (f"SELECT occurred_at,username,terminal_ip,outcome FROM auth_events "
                    f"WHERE occurred_at >= '{desde}' ORDER BY id")
        subprocess.run(SSH[:1] + ["-t", "-o", "ServerAliveInterval=15", "-p", str(PORT["app"]), f"ubuntu@{GW}",
                                  f"sudo mysql -t sdn_g2 -e \"{consulta}\" > /home/ubuntu/auth_events_r1.txt && echo exportado"])
        txt, _ = ssh("app", "cat /home/ubuntu/auth_events_r1.txt && rm -f /home/ubuntu/auth_events_r1.txt")
        (out / "auth_events_ventana.txt").write_text(txt, encoding="utf-8")

    (out / "datos.json").write_text(json.dumps(datos, indent=1), encoding="utf-8")
    r = analizar(datos)
    (out / "resumen.json").write_text(json.dumps(r, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(r, indent=1, ensure_ascii=False))
    print(f"Resultados en {out}")
    return 0


def analizar(d: dict) -> dict:
    ciclos = d["ciclos"]
    ok = [c for c in ciclos if c["login"]["codigo"] == 303]
    cap_logins = {n: [f for f in v if f["login"]["codigo"] == 303] for n, v in d["capacidad"].items()}
    total_ok = sum(len(v) for v in cap_logins.values())
    lg = d["loginguard"]
    fallos = lg["fallos_h1"] + lg["fallos_h2"]
    return {
        "steal_app_pct": d["steal_app_pct"],
        "latencia_ms": {
            "tcp": resumen([h["tcp_ms"] for h in d["handshake"]]),
            "tls": resumen([h["tls_ms"] for h in d["handshake"]]),
            "scrypt_verificacion_app": resumen(d["scrypt_app_ms"]),
            "health_sincronizacion": resumen([s["ms"] for s in d["salud"] if s["codigo"] == 200]),
            "get_formulario": resumen([c["form"]["ms"] for c in ciclos]),
            "post_login_hasta_303": resumen([c["login"]["ms"] for c in ok]),
            "303_a_primer_acceso_lms": resumen([c.get("lms_primer_acceso_ms") for c in ok]),
            "get_panel": resumen([c["panel"]["ms"] for c in ok]),
            "post_logout": resumen([c["logout"]["ms"] for c in ok]),
            "logout_a_corte_lms": resumen([c.get("lms_corte_ms") for c in ok]),
        },
        "ciclos": {"total": len(ciclos), "login_303": len(ok),
                   "lms_bloqueado_antes_del_login": sum(not c["lms_antes"] for c in ciclos),
                   "otros_codigos": sorted({c["login"]["codigo"] for c in ciclos} - {303})},
        "capacidad": {"duracion_s": d["parametros"]["capacidad_s"], "logins_ok": total_ok,
                      "logins_por_s": round(total_ok / d["parametros"]["capacidad_s"], 2),
                      "por_terminal": {n: len(v) for n, v in cap_logins.items()},
                      "fallidos": {n: sorted({f["login"]["codigo"] for f in v} - {303}) for n, v in d["capacidad"].items()},
                      "login_ms": resumen([f["login"]["ms"] for v in cap_logins.values() for f in v])},
        "loginguard": {"fallos_codigos": [f["codigo"] for f in fallos],
                       "invalidos_rechazados_pct": round(100 * sum(f["codigo"] == 401 for f in fallos) / len(fallos), 1),
                       "correcta_tras_8_fallos_h2": lg["correcta_h2"]["login"]["codigo"],
                       "correcta_tras_8_fallos_h3": lg["correcta_h3"]["login"]["codigo"],
                       "cuenta_b_h3": lg.get("cuenta_b_h3", {}).get("login", {}).get("codigo"),
                       "desbloqueo_estimado": lg["desbloqueo_estimado"]},
    }


if __name__ == "__main__":
    sys.exit(main())
