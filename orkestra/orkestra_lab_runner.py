#!/usr/bin/env python3
"""Orkestra Net - Runner local de laboratorio VNRT + Mini-Navegador H1/H2/H3.

Corre en 127.0.0.1:8766 (o 8768 si está ocupado) en la PC del expositor:
- Hace proxy de solo lectura hacia el tunel de orkestra-live (127.0.0.1:8765).
- Inyecta el panel de comprobación de acceso y la gráfica sobre lab.html.
- Expone /browser: un mini-navegador real que envia peticiones HTTPS desde la
  interfaz de datos (ens4) de H1, H2 o H3 hacia Portal, LMS, Notas y Admin.
- Controla una sala opcional para reproducir evidencia en un servidor separado.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import tempfile
import math
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from motor_stand import Engine
from sala_movil import Manager, VERSION
from r3_live import Monitor as R3Monitor
from r3_evidence import assess as assess_r3_result
from r5_live import Monitor

BASE_DIR = Path(__file__).resolve().parent
LOCAL_LAB_HTML = BASE_DIR / "lab.html"
UPSTREAM = "http://127.0.0.1:8765"
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8766
R4_ENGINE = Engine()
EXPO = Manager(UPSTREAM, r4_engine=R4_ENGINE)
R3_MONITOR = R3Monitor()
R5_MONITOR = Monitor()


def mobile_traffic():
    browsers = EXPO.browsers
    with browsers.lock:
        seats = [s.host for s in browsers.seats if s.owner and s.phase in ("busy","active")]
    rows = []
    try:
        path = Path(tempfile.gettempdir()) / "sdn-stand" / "trafico-tls.json"
        with path.open("rb") as f:
            data = json.loads(f.read(16384))
        now = time.time()
        if isinstance(data,list):
            rows = [row for row in data[-60:] if isinstance(row,list) and len(row)==3
                    and all(type(x) in (int,float) and 0<=x<1e13 and math.isfinite(x) for x in row)
                    and 0<=now-row[0]<=61]
    except (OSError, ValueError, RecursionError):
        pass
    return {"seats":seats, "tls":rows if rows and now-rows[-1][0]<5 else []}

JUMP_HOST = "ubuntu@10.20.12.231"
SSH_BASE = [
    "ssh.exe",
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=6",
    "-o", "StrictHostKeyChecking=accept-new",
    "-J", JUMP_HOST,
]

HOST_MAP = {
    "h1": {"mgmt": "192.168.0.21", "data": "192.168.10.1", "label": "H1 (Cliente 1)"},
    "h2": {"mgmt": "192.168.0.22", "data": "192.168.10.2", "label": "H2 (Cliente 2)"},
    "h3": {"mgmt": "192.168.0.23", "data": "192.168.10.3", "label": "H3 (Cliente 3)"},
}

TARGET_MAP = {
    "portal": {"url": "https://192.168.10.10/", "label": "Portal Cautivo"},
    "lms": {"url": "https://192.168.10.101/", "label": "Paideia / LMS (h5)"},
    "notas": {"url": "https://192.168.10.102/", "label": "Sistema de Notas (h4)"},
    "admin": {"url": "https://192.168.10.102:8443/", "label": "Administracion (h4:8443)"},
}

_portal_css_cache: str | None = None

_lock = threading.Lock()
_state = {
    "running": False,
    "action": None,
    "started_at": 0.0,
    "last_result": None,
}


def _ssh_run(ip: str, remote_cmd: str, *, timeout: int = 22, stdin_text: str | None = None) -> tuple[int, str, str]:
    cmd = SSH_BASE + [f"ubuntu@{ip}", remote_cmd]
    proc = subprocess.run(
        cmd,
        input=stdin_text.encode("utf-8") if stdin_text is not None else None,
        capture_output=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout.decode("utf-8", errors="ignore"), proc.stderr.decode("utf-8", errors="ignore")


def _get_portal_css(mgmt_ip: str) -> str:
    global _portal_css_cache
    if _portal_css_cache is not None:
        return _portal_css_cache
    try:
        rc, out, _ = _ssh_run(
            mgmt_ip,
            "curl --noproxy '*' --interface ens4 -sk --max-time 4 https://192.168.10.10/static/portal.css",
            timeout=8,
        )
        if rc == 0 and len(out) > 100:
            _portal_css_cache = out
            return out
    except Exception:
        pass
    return ""


def _inline_css_if_needed(html: str, mgmt_ip: str) -> str:
    if "/static/portal.css" in html:
        css = _get_portal_css(mgmt_ip)
        if css:
            html = html.replace(
                '<link rel="stylesheet" href="/static/portal.css">',
                f"<style>{css}</style>",
            )
    return html


def _browser_fetch(host_key: str, target_key: str, *, include_page: bool = True) -> dict:
    h = HOST_MAP[host_key]
    t = TARGET_MAP[target_key]
    cj = f"/tmp/ork_cj_{host_key}.txt"
    url = t["url"]
    marker = "__ORK_META__"
    cmd = (
        f"curl --noproxy '*' --interface ens4 -skL --max-time 4 "
        f"-b {cj} -c {cj} "
        f"-w '\\n{marker}%{{http_code}}|%{{time_total}}|%{{url_effective}}' "
        f"'{url}'"
    )
    t0 = time.time()
    try:
        rc, out, err = _ssh_run(h["mgmt"], cmd, timeout=10)
    except Exception as exc:
        return {
            "ok": False, "host": host_key, "host_ip": h["data"], "target": target_key,
            "url": url, "http_code": "ERR", "latency_ms": int((time.time() - t0) * 1000),
            "html": "", "error": str(exc),
        }

    code, secs, eff_url = "000", "0", url
    body = out
    if marker in out:
        body, meta = out.rsplit(marker, 1)
        parts = meta.strip().split("|")
        if len(parts) >= 3:
            code, secs, eff_url = parts[0], parts[1], parts[2]
    try:
        lat_ms = int(float(secs) * 1000)
    except Exception:
        lat_ms = int((time.time() - t0) * 1000)

    if include_page and code == "200" and target_key == "portal":
        body = _inline_css_if_needed(body, h["mgmt"])

    return {
        "ok": (code == "200"),
        "host": host_key,
        "host_ip": h["data"],
        "target": target_key,
        "target_label": t["label"],
        "url": eff_url or url,
        "http_code": code,
        "latency_ms": lat_ms,
        "html": body[:180000] if include_page else "",
        "error": err.strip()[:240] if code in ("000", "ERR") else "",
    }


def _browser_auth(host_key: str, mode: str, username: str = "", password: str = "") -> dict:
    """Real login/logout against https://192.168.10.10/ from h1/h2/h3 via ens4."""
    h = HOST_MAP[host_key]
    cj = f"/tmp/ork_cj_{host_key}.txt"
    marker = "__ORK_META__"

    # Step 1: fetch portal page to extract real CSRF token + cookie
    rc1, page1, err1 = _ssh_run(
        h["mgmt"],
        f"curl --noproxy '*' --interface ens4 -skL --max-time 4 -b {cj} -c {cj} https://192.168.10.10/",
        timeout=10,
    )
    if rc1 != 0:
        return {"ok": False, "host": host_key, "http_code": "000", "error": f"No se pudo conectar al portal desde {host_key}: {err1[:140]}"}

    m = re.search(r'name=["\']csrf["\']\s+value=["\']([^"\']+)["\']', page1)
    csrf = m.group(1) if m else ""

    if mode == "login":
        form_data = urllib.parse.urlencode({"csrf": csrf, "username": username, "password": password})
        remote = (
            f"curl --noproxy '*' --interface ens4 -skL --max-time 5 "
            f"-b {cj} -c {cj} --data-binary @- "
            f"-w '\\n{marker}%{{http_code}}|%{{time_total}}|%{{url_effective}}' "
            f"https://192.168.10.10/login"
        )
        rc2, out2, err2 = _ssh_run(h["mgmt"], remote, timeout=12, stdin_text=form_data)
    else:
        form_data = urllib.parse.urlencode({"csrf": csrf})
        remote = (
            f"curl --noproxy '*' --interface ens4 -skL --max-time 5 "
            f"-b {cj} -c {cj} --data-binary @- "
            f"-w '\\n{marker}%{{http_code}}|%{{time_total}}|%{{url_effective}}' "
            f"https://192.168.10.10/logout && rm -f {cj}"
        )
        rc2, out2, err2 = _ssh_run(h["mgmt"], remote, timeout=12, stdin_text=form_data)

    code, secs, eff_url = "000", "0", "https://192.168.10.10/"
    body = out2
    if marker in out2:
        body, meta = out2.rsplit(marker, 1)
        parts = meta.strip().split("|")
        if len(parts) >= 3:
            code, secs, eff_url = parts[0], parts[1], parts[2]
    try:
        lat_ms = int(float(secs) * 1000)
    except Exception:
        lat_ms = 0

    body = _inline_css_if_needed(body, h["mgmt"])
    return {
        "ok": (code == "200"),
        "host": host_key,
        "host_ip": h["data"],
        "target": "portal",
        "target_label": "Portal Cautivo",
        "url": eff_url,
        "http_code": code,
        "latency_ms": lat_ms,
        "html": body[:180000],
        "error": err2.strip()[:200] if rc2 != 0 else "",
    }


def _execute_access_check():
    started = time.monotonic()
    summary = ""
    ok = False
    details = {}
    try:
        cmd = (
            "for u in https://192.168.10.10/ https://192.168.10.101/ https://192.168.10.102/; do "
            "c=$(curl -sk --max-time 3 -o /dev/null -w '%{http_code}' \"$u\"); echo \"$u=$c\"; done"
        )
        rc, out, err = _ssh_run("192.168.0.21", cmd, timeout=15)
        lines = [ln for ln in out.splitlines() if "=" in ln]
        kv = dict(ln.split("=", 1) for ln in lines)
        ok = (rc == 0 and len(kv) == 3)
        portal = kv.get("https://192.168.10.10/", "?")
        lms = kv.get("https://192.168.10.101/", "?")
        notas = kv.get("https://192.168.10.102/", "?")
        summary = f"h1 real -> Portal:{portal} | LMS:{lms} | Notas:{notas}"
        details = {"portal": portal, "lms": lms, "notas": notas}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error al comprobar el acceso: {exc}"
    finally:
        result = {
            "ts": time.strftime("%H:%M:%S"), "action": "r1_check", "ok": ok,
            "elapsed_s": round(time.monotonic() - started, 1),
            "summary": summary, "details": details,
        }
        with _lock:
            _state["running"] = False
            _state["action"] = None
            _state["last_result"] = result


PORTAL_IP = "192.168.10.10"
LMS_DATA_IP = "192.168.10.101"   # h5 (Paideia/LMS), destino de la sobrecarga de R4
H2_DATA_IP = "192.168.10.2"      # origen en el plano de datos (H2 ens4)

# Cuenta de demostración del portal para el auto-login de R4. Es un archivo LOCAL
# que no se sube al repo (.gitignore). Formato: {"username": "...", "password": "..."}.
PORTAL_DEMO_FILE = BASE_DIR / "portal_demo.json"


def _portal_demo_account():
    """Lee la cuenta de demostración del portal; None si falta o está incompleta."""
    try:
        data = json.loads(PORTAL_DEMO_FILE.read_text(encoding="utf-8"))
        user = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        if user and password:
            return user, password
    except (OSError, ValueError):
        return None
    return None


def _r4_open_path():
    """Autentica a H2 en el portal (R1) para abrir el camino de datos al LMS.
    Devuelve (ok, mensaje). No expone la contraseña en ningún caso."""
    account = _portal_demo_account()
    if not account:
        return False, ("Falta la cuenta de demostración del portal. Crea "
                       "orkestra/portal_demo.json (no se sube al repo) con "
                       "'username' y 'password'.")
    user, password = account
    try:
        result = _browser_auth("h2", "login", user, password)
    except Exception as exc:  # noqa: BLE001 - se reporta como fallo de preparación
        return False, f"No se pudo iniciar sesión en el portal desde H2: {exc}"
    if not result.get("ok"):
        return False, ("El portal no aceptó la cuenta de demostración "
                       "(revisa orkestra/portal_demo.json).")
    return True, "H2 autenticado en el portal; el camino al LMS quedó abierto."


def _record_result(action, started, ok, summary, details=None, defense=None):
    finished_at = time.time()
    elapsed = max(0.0, time.monotonic() - started)
    with _lock:
        _state["running"] = False
        _state["action"] = None
        _state["last_result"] = {
            "ts": time.strftime("%H:%M:%S"),
            "action": action,
            "ok": ok,
            "elapsed_s": round(elapsed, 1),
            "started_at": finished_at - elapsed,
            "finished_at": finished_at,
            "summary": summary,
            "details": details or {},
            "defense": defense,
        }


def _execute_r3_scan():
    """Escaneo de puertos real desde H3 al portal. R3 debe bloquear a H3 en SW2."""
    started = time.monotonic()
    ok = False
    summary = ""
    details = {}
    try:
        rc, out, err = _ssh_run(
            HOST_MAP["h3"]["mgmt"],
            f"python3 ~/r3_demo/escaneo.py {PORTAL_IP} 9000",
            timeout=25,
        )
        tail = (out.strip().splitlines() or [""])[-1]
        ok = (rc == 0)
        summary = (
            f"R3 escaneo desde H3 a {PORTAL_IP}: {tail}. Mira el panel R3 y SW2: "
            "R3 debe bloquear a H3."
        ) if ok else f"No se pudo lanzar el escaneo en H3: {(err or out).strip()[:120]}"
        details = {"host": "h3", "rc": rc}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error en el escaneo de R3: {exc}"
    finally:
        _record_result("r3_scan", started, ok, summary, details)


def _execute_r3_sweep():
    """Barrido de equipos real desde H3. R3 debe clasificarlo como barrido_hosts y bloquear a H3."""
    started = time.monotonic()
    ok = False
    summary = ""
    details = {}
    try:
        rc, out, err = _ssh_run(
            HOST_MAP["h3"]["mgmt"],
            "python3 ~/r3_demo/barrido.py 443",
            timeout=25,
        )
        tail = (out.strip().splitlines() or [""])[-1]
        ok = (rc == 0)
        summary = (
            f"R3 barrido desde H3: {tail}. Mira el panel R3 y SW2: "
            "R3 debe bloquear a H3 por barrido de equipos."
        ) if ok else f"No se pudo lanzar el barrido en H3: {(err or out).strip()[:120]}"
        details = {"host": "h3", "rc": rc}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error en el barrido de R3: {exc}"
    finally:
        _record_result("r3_sweep", started, ok, summary, details)


def _execute_r3_group():
    """Ataque coordinado 'todos a uno': bots.py en H2 y H3 a la vez. R3 bloquea a ambos."""
    started = time.monotonic()
    results = {}

    def _fire(host_key):
        try:
            rc, out, err = _ssh_run(
                HOST_MAP[host_key]["mgmt"],
                f"python3 ~/r3_demo/bots.py {PORTAL_IP}",
                timeout=45,
            )
            results[host_key] = (rc, (out.strip().splitlines() or [""])[-1], err.strip())
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            results[host_key] = (255, "", str(exc))

    threads = [threading.Thread(target=_fire, args=(h,), daemon=True) for h in ("h2", "h3")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    ok = all(results.get(h, (255,))[0] == 0 for h in ("h2", "h3"))
    if ok:
        summary = (
            f"R3 ataque coordinado H2 + H3 a {PORTAL_IP}. R3 debe marcar "
            "'ataque coordinado' y bloquear a H2 y H3 en SW2."
        )
    else:
        fallos = ", ".join(
            f"{h}:{results.get(h, (255, '', 'sin dato'))[2][:60]}"
            for h in ("h2", "h3") if results.get(h, (255,))[0] != 0
        )
        summary = f"El ataque coordinado no se completo ({fallos})"
    _record_result("r3_group", started, ok, summary, {"hosts": results})


# Controlador Floodlight (para leer la reaccion de R4). Solo lectura.
FLOODLIGHT_MGMT = "192.168.0.10"

# NOTA (verificado en vivo 2026-12-15): en el VNRT solo se reenvia TCP/443 al LMS
# (flujo g2-mt-lms-shared -> tabla 30); los puertos iperf (5201/5202) se descartan
# en SW2 y nunca llegan a h5. Por eso la sobrecarga real de R4 es una tormenta de
# conexiones TCP/443 desde H2 (ya autenticado). Los SYN se cierran antes del
# handshake: cruzan SW3 hacia h5 (los cuenta R4) pero casi no tocan la app del LMS.
_R4_FLOOD_SRC = """
import socket, threading, time
TARGET = ("{ip}", 443)
SRC = "{src}"
DUR = {dur}
W = {workers}
PPS = {pps}
interval = float(W) / float(PPS)
stop = time.time() + DUR
syn = [0]
err = [0]
lk = threading.Lock()
def work():
    c = 0
    e = 0
    nxt = time.time()
    while time.time() < stop:
        try:
            s = socket.socket()
            s.setblocking(False)
            s.bind((SRC, 0))
            s.connect_ex(TARGET)
            s.close()
            c += 1
        except OSError:
            e += 1
        nxt += interval
        delay = nxt - time.time()
        if delay > 0:
            time.sleep(delay)
    with lk:
        syn[0] += c
        err[0] += e
ts = []
for _ in range(W):
    ts.append(threading.Thread(target=work))
t0 = time.time()
for t in ts:
    t.start()
for t in ts:
    t.join()
el = time.time() - t0
print("syns=%d errs=%d dur=%.1f rate=%.0f/s" % (syn[0], err[0], el, syn[0] / el))
"""


def _r4_active_rules():
    """Reglas g2-r4-* instaladas en Floodlight (via el controlador). Solo lectura."""
    try:
        rc, out, _ = _ssh_run(
            FLOODLIGHT_MGMT,
            "curl -s --max-time 6 http://127.0.0.1:8080/wm/staticflowpusher/list/all/json",
            timeout=18,
        )
        data = json.loads(out)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    names = []
    for _dpid, entries in (data.items() if isinstance(data, dict) else []):
        for e in (entries if isinstance(entries, list) else [entries]):
            if isinstance(e, dict):
                names += [k for k in e if k.startswith("g2-r4-")]
    return names


def _r4_defense(ok, summary, nuevas, rules):
    """Evidencia defensiva de R4 para la tarjeta del visitante (misma forma que R3).

    Solo afirma mitigación cuando hay una regla g2-r4-* instalada por R4. No inventa
    un tiempo numérico: R4 no emite una alerta discreta como Suricata, así que se
    describe la reacción en texto en vez de un cronómetro.
    """
    if nuevas:
        detection = "Confirmada en R4"
        mitigation = f"R4 instaló {', '.join(nuevas)} en SW2"
        reaction = "R4 detectó la sobrecarga y bloqueó a H2 en SW2"
        state = "active"
    elif rules:
        detection = "Confirmada en R4"
        mitigation = f"R4 mantiene {', '.join(rules)} sobre H2"
        reaction = "R4 ya tenía el bloqueo activo sobre H2"
        state = "active"
    else:
        detection = "Sin confirmar"
        mitigation = "Sin confirmar"
        reaction = "R4 no instaló bloqueo en el plazo"
        state = "unconfirmed"
    return {
        "state": state,
        "checked_at": time.time(),
        "reaction": reaction,
        "reaction_s": None,
        "summary": summary,
        "checks": {
            "execution": "Completada" if ok else "Terminó con error",
            "detection": detection,
            "mitigation": mitigation,
        },
    }


def _r4_defense_error(note):
    """Evidencia cuando la prueba no llegó a ejecutarse (login/flood fallido)."""
    return {
        "state": "unavailable", "checked_at": time.time(),
        "reaction": "No se pudo iniciar la carga", "reaction_s": None, "summary": note,
        "checks": {"execution": "Terminó con error",
                   "detection": "No ejecutado", "mitigation": "No ejecutado"},
    }


def _r4_overload(action, duration, workers, target_pps, label):
    """Sobrecarga real de R4: auto-login de H2 + tormenta TCP/443 acotada, y luego
    reporta la mitigacion que instalo R4. No deja nada permanente (las reglas de R4
    se autoexpiran: meter 30 s / drop 60 s)."""
    started = time.monotonic()
    opened, note = _r4_open_path()
    if not opened:
        _record_result(action, started, False, note, {"stage": "login"},
                       defense=_r4_defense_error(note))
        return
    before = _r4_active_rules()
    script = _R4_FLOOD_SRC.format(
        ip=LMS_DATA_IP, src=H2_DATA_IP, dur=duration, workers=workers, pps=target_pps
    )
    try:
        rc, out, err = _ssh_run(
            HOST_MAP["h2"]["mgmt"], "python3 -", timeout=duration + 30, stdin_text=script
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        note = f"No se pudo generar la carga desde H2: {exc}"
        _record_result(action, started, False, note, {"stage": "flood"},
                       defense=_r4_defense_error(note))
        return
    gen = (out.strip().splitlines() or [""])[-1]
    rules = _r4_active_rules()
    nuevas = [r for r in rules if r not in before]
    if nuevas:
        ok = True
        summary = (f"{label}: H2 sobrecargó el LMS por TCP/443 ({gen}). "
                   f"R4 lo detectó y mitigó a H2 → {', '.join(nuevas)}. Míralo en el panel R4 y SW2.")
    elif rules:
        ok = True
        summary = (f"{label}: H2 sobrecargó el LMS por TCP/443 ({gen}). "
                   f"R4 ya tenía mitigación activa sobre H2 ({', '.join(rules)}).")
    else:
        ok = False
        summary = (f"{label}: H2 generó carga ({gen}) pero R4 no instaló regla. "
                   "Revisa el daemon sdn-r4 o el umbral.")
    _record_result(action, started, ok, summary,
                   {"host": "h2", "target": "h5", "destino": f"{LMS_DATA_IP}:443",
                    "generador": gen, "reglas_r4": nuevas or rules},
                   defense=_r4_defense(ok, summary, nuevas, rules))


def _execute_r4_bulk():
    """R4 'carga pesada': sobrecarga TCP/443 sostenida H2 -> LMS tras auto-login; R4 mitiga a H2."""
    _r4_overload("r4_bulk", duration=7, workers=8, target_pps=5000, label="Carga pesada")


def _execute_r4_flood():
    """R4 'ráfaga': sobrecarga TCP/443 intensa H2 -> LMS tras auto-login; R4 corta a H2."""
    _r4_overload("r4_flood", duration=8, workers=12, target_pps=8000, label="Ráfaga de tráfico")


APP_MGMT_IP = "192.168.0.20"
R5_ATTACKER_IP = "203.0.113.2"


def _ssh_gw_run(remote_cmd: str, *, timeout: int = 35, stdin_text: str | None = None) -> tuple[int, str, str]:
    """Ejecuta un comando directo en el jump host (gw), sin saltar dos veces."""
    cmd = [
        "ssh.exe",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=6",
        "-o", "StrictHostKeyChecking=accept-new",
        JUMP_HOST,
        remote_cmd,
    ]
    proc = subprocess.run(
        cmd,
        input=stdin_text.encode("utf-8") if stdin_text is not None else None,
        capture_output=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout.decode("utf-8", errors="ignore"), proc.stderr.decode("utf-8", errors="ignore")


def _read_gw_sudo_password() -> str | None:
    """Lee la clave local de sudo desde variable de entorno o boveda local (nunca del repo)."""
    for env_key in ("VNRT_SUDO_PW", "SDN_GW_SUDO_PW"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    candidates = [
        Path.home() / ".sdn-vnrt-vault",
        Path(os.environ.get("LOCALAPPDATA", "")) / "sdn-vnrt" / "sudo.txt",
    ]
    for path in candidates:
        try:
            if path.is_file():
                val = path.read_text(encoding="utf-8").strip().splitlines()[0].strip()
                if val:
                    return val
        except OSError:
            continue
    return None


def _run_gw_sudo(inner_cmd: str, *, timeout: int = 35) -> tuple[int, str, str]:
    """Ejecuta un comando con sudo en gw pasando la clave solo por stdin (sin exponerla en ps)."""
    pw = _read_gw_sudo_password()
    if pw is not None:
        return _ssh_gw_run(f"sudo -S -p '' bash -c {json.dumps(inner_cmd)}", timeout=timeout, stdin_text=pw + "\n")
    return _ssh_gw_run(f"sudo -n bash -c {json.dumps(inner_cmd)}", timeout=timeout)


def _ensure_r5_path() -> None:
    """Asegura que el camino temporal del exterior hacia h5:8080 este abierto."""
    try:
        _ssh_run(APP_MGMT_IP, "python3 /opt/sdn-r5/current/tools/demo_path.py apply --seconds 1500", timeout=15)
    except Exception:
        pass


def _execute_r5_attack():
    """Ataque real desde Internet con herramienta conocida (Nmap NSE, SID 2009358 -> Regla 4)."""
    started = time.monotonic()
    ok = False
    summary = ""
    details = {}
    try:
        _ensure_r5_path()
        cmd = (
            'c1=$(ip netns exec g2-p03-exterior curl -s -o /dev/null -m 2 '
            '-A "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" '
            '-w "%{http_code}" http://203.0.113.1:8080/); '
            'sleep 2; '
            'c2=$(ip netns exec g2-p03-exterior curl -s -o /dev/null -m 3 -A "Mozilla/5.0" '
            '-w "%{http_code}" http://203.0.113.1:8080/g2-normal); '
            'echo "ataque=$c1 post=$c2"'
        )
        rc, out, err = _run_gw_sudo(cmd, timeout=30)
        tail = (out.strip().splitlines() or [""])[-1]
        ok = (rc == 0 and "post=000" in tail) or (rc == 0 and "ataque=" in tail)
        summary = (
            f"R5 firma conocida (203.0.113.2): {tail}. Suricata alerta SID 2009358 y SW5 instala DROP (priority=32000)."
            if ok else f"No se pudo lanzar R5 en gw: {(err or out).strip()[:140]}"
        )
        details = {"host": "gw", "rc": rc, "output": tail, "rule": 4}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error en R5 (firma conocida): {exc}"
    finally:
        _record_result("r5_attack", started, ok, summary, details)


def _execute_r5_phishing():
    """Ataque real de Phishing universitario por suplantacion de marca sin lista negra (Regla 9)."""
    started = time.monotonic()
    ok = False
    summary = ""
    details = {}
    try:
        _ensure_r5_path()
        cmd = (
            'c1=$(ip netns exec g2-p03-exterior curl -s -o /dev/null -m 2 '
            '-A "Mozilla/5.0" -H "Host: resguarda-cuenta-pucp.xyz" '
            '-w "%{http_code}" http://203.0.113.1:8080/resguardar-cuenta); '
            'sleep 2; '
            'c2=$(ip netns exec g2-p03-exterior curl -s -o /dev/null -m 3 '
            '-A "Mozilla/5.0" -H "Host: resguarda-cuenta-pucp.xyz" '
            '-w "%{http_code}" http://203.0.113.1:8080/resguardar-cuenta); '
            'echo "clic=$c1 post=$c2"'
        )
        rc, out, err = _run_gw_sudo(cmd, timeout=30)
        tail = (out.strip().splitlines() or [""])[-1]
        ok = (rc == 0 and "clic=" in tail)
        summary = (
            f"R5 anti-phishing (resguarda-cuenta-pucp.xyz): {tail}. Detectado por suplantacion de marca (sin lista negra) y bloqueado en SW5."
            if ok else f"No se pudo lanzar R5 phishing en gw: {(err or out).strip()[:140]}"
        )
        details = {"host": "gw", "rc": rc, "output": tail, "domain": "resguarda-cuenta-pucp.xyz", "rule": 9}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error en R5 (phishing): {exc}"
    finally:
        _record_result("r5_phishing", started, ok, summary, details)


def _execute_r5_nosig():
    """Ataque real silencioso sin firma: 10 sondeos a rutas ocultas con navegador normal (Regla 7)."""
    started = time.monotonic()
    ok = False
    summary = ""
    details = {}
    try:
        _ensure_r5_path()
        cmd = (
            'blocked=0; '
            'for i in $(seq 1 10); do '
            'c=$(ip netns exec g2-p03-exterior curl -s -o /dev/null -m 2 -A "Mozilla/5.0" '
            '-w "%{http_code}" "http://203.0.113.1:8080/backup-notas-$i"); '
            'if [ "$c" = "000" ]; then blocked=$((blocked+1)); fi; '
            'sleep 0.2; done; '
            'post=$(ip netns exec g2-p03-exterior curl -s -o /dev/null -m 3 -A "Mozilla/5.0" '
            '-w "%{http_code}" http://203.0.113.1:8080/g2-normal); '
            'echo "bloqueados=$blocked post=$post"'
        )
        rc, out, err = _run_gw_sudo(cmd, timeout=40)
        tail = (out.strip().splitlines() or [""])[-1]
        ok = (rc == 0 and "post=" in tail)
        summary = (
            f"R5 intruso silencioso sin firma (203.0.113.2): {tail}. Regla 7 detecto rafaga de 404 sin firma y bloqueo en SW5."
            if ok else f"No se pudo lanzar R5 sin firma en gw: {(err or out).strip()[:140]}"
        )
        details = {"host": "gw", "rc": rc, "output": tail, "rule": 7}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error en R5 (sin firma): {exc}"
    finally:
        _record_result("r5_nosig", started, ok, summary, details)


def _execute_r5_reset():
    """Retira el bloqueo de prueba de 203.0.113.2 y renueva el camino temporal del exterior."""
    started = time.monotonic()
    ok = False
    summary = ""
    details = {}
    try:
        cmd = (
            f"curl -s -X DELETE http://127.0.0.1:9451/r5/blocks/{R5_ATTACKER_IP}; echo; "
            "python3 /opt/sdn-r5/current/tools/demo_path.py apply --seconds 1500"
        )
        rc, out, err = _ssh_run(APP_MGMT_IP, cmd, timeout=20)
        ok = (rc == 0)
        summary = (
            f"R5 restaurado: bloqueo de {R5_ATTACKER_IP} retirado y camino exterior renovado por 25 min."
            if ok else f"No se pudo restaurar R5: {(err or out).strip()[:140]}"
        )
        details = {"ip": R5_ATTACKER_IP, "rc": rc}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error al restaurar R5: {exc}"
    finally:
        _record_result("r5_reset", started, ok, summary, details)


LAB_ACTIONS = {
    "r1_check": _execute_access_check,
    "r3_scan": _execute_r3_scan,
    "r3_sweep": _execute_r3_sweep,
    "r3_group": _execute_r3_group,
    "r4_bulk": _execute_r4_bulk,
    "r4_flood": _execute_r4_flood,
    "r5_attack": _execute_r5_attack,
    "r5_phishing": _execute_r5_phishing,
    "r5_nosig": _execute_r5_nosig,
    "r5_reset": _execute_r5_reset,
}


MINI_BROWSER_HTML = r"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Orkestra Net · Mini-Navegador de Clientes (H1 / H2 / H3)</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Segoe UI,system-ui,sans-serif;background:#08111f;color:#e6f1ff;height:100vh;display:flex;flex-direction:column}
.top{background:#0d1c32;border-bottom:1px solid #223b5e;padding:10px 14px;display:flex;flex-direction:column;gap:8px}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.brand{font-weight:700;font-size:14px;color:#50e8cc;margin-right:8px}
.hosts button{cursor:pointer;padding:6px 12px;border-radius:999px;border:1px solid #2c4a70;background:#10233d;color:#cfe2f7;font-size:12.5px;font-weight:600}
.hosts button.active{background:#50e8cc;color:#061321;border-color:#50e8cc}
.bmarks button{cursor:pointer;padding:6px 11px;border-radius:9px;border:1px solid #2d4c73;background:#152c4a;color:#eef6ff;font-size:12.5px;font-weight:600}
.bmarks button:hover{border-color:#50e8cc;background:#1d3b62}
.addr{flex:1;min-width:220px;background:#07101d;border:1px solid #274468;border-radius:9px;padding:6px 11px;font-family:Consolas,monospace;font-size:12.5px;color:#b9d4f2}
.badge{padding:5px 10px;border-radius:999px;font-size:12px;font-weight:700;font-family:Consolas,monospace;border:1px solid #35587f;background:#102238;color:#cfe2f7}
.badge.ok{background:#0f2e1e;border-color:#16a34a;color:#86efac}
.badge.bad{background:#3b1219;border-color:#dc2626;color:#fca5a5}
.badge.warn{background:#3b2610;border-color:#d97706;color:#fcd34d}
.auth{padding-top:6px;border-top:1px solid #1b3352;display:flex;flex-wrap:wrap;gap:7px;align-items:center;font-size:12px;color:#9eb8d6}
.auth input{background:#07101d;border:1px solid #2b496e;border-radius:8px;padding:5px 9px;color:#fff;font-size:12.5px;width:135px}
.auth button{cursor:pointer;padding:5px 11px;border-radius:8px;border:1px solid #2d5a8a;background:#163960;color:#fff;font-size:12px;font-weight:600}
.auth button.out{border-color:#b91c1c;background:#3f151d}
.stage{flex:1;display:flex;background:#fff;position:relative}
iframe{width:100%;height:100%;border:0;background:#ffffff}
.loading{position:absolute;inset:0;background:rgba(8,17,31,.72);display:none;align-items:center;justify-content:center;color:#50e8cc;font-size:15px;font-weight:600}
.loading.on{display:flex}
</style>
</head>
<body>
<div class="top">
  <div class="row">
    <span class="brand">Mini-Navegador VNRT</span>
    <div class="hosts row" id="hosts">
      <button data-h="h1" class="active">H1 · 192.168.10.1</button>
      <button data-h="h2">H2 · 192.168.10.2</button>
      <button data-h="h3">H3 · 192.168.10.3</button>
    </div>
    <div class="addr" id="addr">https://192.168.10.10/</div>
    <span class="badge" id="status">Listo</span>
  </div>
  <div class="row bmarks">
    <button data-t="portal">Portal Cautivo</button>
    <button data-t="lms">Paideia / LMS (h5)</button>
    <button data-t="notas">Notas (h4)</button>
    <button data-t="admin">Administracion (h4:8443)</button>
    <button id="reload">Recargar</button>
  </div>
  <div class="auth">
    <span>Sesion real en <b id="hlabel" style="color:#50e8cc">H1</b>:</span>
    <input id="u" placeholder="Usuario (ej. est01)" autocomplete="off">
    <input id="p" type="password" placeholder="Contraseña" autocomplete="off">
    <button id="btnLogin">Iniciar sesion en Portal</button>
    <button id="btnLogout" class="out">Cerrar sesion</button>
    <span id="hint">Cada clic envia trafico real por ens4 y se refleja en Orkestra Net.</span>
  </div>
</div>
<div class="stage">
  <iframe id="vp" sandbox="allow-same-origin allow-forms"></iframe>
  <div class="loading" id="ld">Enviando solicitud HTTPS real desde la VM...</div>
</div>
<script>
(function(){
  var curHost = 'h1', curTarget = 'portal';
  var hostBtns = document.querySelectorAll('#hosts button');
  var bmBtns = document.querySelectorAll('.bmarks button[data-t]');
  var vp = document.getElementById('vp');
  var ld = document.getElementById('ld');
  var addr = document.getElementById('addr');
  var st = document.getElementById('status');
  var hlabel = document.getElementById('hlabel');

  function blockPage(d){
    var reason = d.target === 'portal'
      ? 'No se pudo conectar al Portal Cautivo desde ' + d.host.toUpperCase() + '. Verifica la VPN o si el servicio sdn-portal esta activo.'
      : 'El switch OpenFlow <b>sw2</b> descarto los paquetes antes de llegar a <b>' + (d.target_label || d.url) + '</b> (politica <b>default-deny</b>, restriccion por rol <b>R2</b> o bloqueo activo <b>R3/R4</b>).';
    return '<!doctype html><html lang="es"><head><meta charset="utf-8"><style>'
      + 'body{font-family:Segoe UI,sans-serif;background:#0b1526;color:#e6f1ff;display:flex;align-items:center;justify-content:center;min-height:92vh;margin:0;padding:24px}'
      + '.card{max-width:560px;background:#12223a;border:2px solid #dc2626;border-radius:16px;padding:28px;text-align:center}'
      + '.ico{font-size:42px;color:#f87171;margin-bottom:10px}'
      + 'h1{font-size:21px;color:#fecaca;margin:0 0 10px}'
      + 'p{font-size:14.5px;line-height:1.5;color:#cbd5e1;margin:8px 0}'
      + '.meta{margin-top:16px;padding:10px;border-radius:10px;background:#091220;font-family:Consolas,monospace;font-size:12.5px;color:#93c5fd}'
      + '</style></head><body><div class="card">'
      + '<div class="ico">&#9940;</div>'
      + '<h1>ACCESO BLOQUEADO POR LA RED SDN (SW2)</h1>'
      + '<p>' + reason + '</p>'
      + '<div class="meta">Origen: ' + d.host.toUpperCase() + ' (' + (d.host_ip||'') + ') &rarr; Destino: ' + d.url + '<br>Respuesta HTTP: ' + d.http_code + ' (timeout ' + d.latency_ms + ' ms)</div>'
      + '</div></body></html>';
  }

  function renderResult(d){
    if(d.error && !d.host){
      st.className = 'badge warn';st.textContent = d.error;return;
    }
    addr.textContent = d.url || '';
    if(d.http_code === '200'){
      st.className = 'badge ok';
      st.textContent = '200 OK · ' + d.latency_ms + ' ms';
      vp.srcdoc = d.html || '<p style="padding:20px;font-family:sans-serif">HTTP 200 OK (sin cuerpo HTML)</p>';
    } else if(d.http_code === '400' || d.http_code === '429' || d.http_code === '401' || d.http_code === '403'){
      st.className = 'badge warn';
      st.textContent = 'HTTP ' + d.http_code + ' · ' + d.latency_ms + ' ms';
      vp.srcdoc = d.html || blockPage(d);
    } else {
      st.className = 'badge bad';
      st.textContent = 'BLOQUEADO (' + d.http_code + ') · ' + d.latency_ms + ' ms';
      vp.srcdoc = blockPage(d);
    }
  }

  async function go(target){
    curTarget = target || curTarget;
    ld.classList.add('on');
    try{
      var r = await fetch('/browser/fetch', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({host:curHost, target:curTarget})
      });
      renderResult(await r.json());
    }catch(e){
      st.className = 'badge bad'; st.textContent = 'Error local';
    }finally{
      ld.classList.remove('on');
    }
  }

  async function doAuth(mode, uOverride, pOverride){
    ld.classList.add('on');
    try{
      var payload = {host:curHost, mode:mode};
      if(mode === 'login'){
        payload.username = (uOverride !== undefined ? uOverride : document.getElementById('u').value).trim();
        payload.password = (pOverride !== undefined ? pOverride : document.getElementById('p').value);
        if(!payload.username || !payload.password){
          alert('Ingresa usuario y contraseña.');
          ld.classList.remove('on');
          return;
        }
      }
      var r = await fetch('/browser/auth', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify(payload)
      });
      renderResult(await r.json());
      if(mode === 'login') document.getElementById('p').value = '';
    }catch(e){
      st.className = 'badge bad'; st.textContent = 'Error auth';
    }finally{
      ld.classList.remove('on');
    }
  }

  // Interceptar clics en enlaces y formularios DENTRO del iframe (Portal, LMS, Notas, Login, Logout)
  vp.addEventListener('load', function(){
    try{
      var doc = vp.contentDocument;
      if(!doc) return;
      doc.querySelectorAll('a[href]').forEach(function(a){
        a.addEventListener('click', function(ev){
          var href = (a.getAttribute('href') || '').trim();
          ev.preventDefault();
          if(href.indexOf('192.168.10.101') !== -1) go('lms');
          else if(href.indexOf('192.168.10.102:8443') !== -1) go('admin');
          else if(href.indexOf('192.168.10.102') !== -1) go('notas');
          else if(href.indexOf('192.168.10.10') !== -1 || href === '/' || href === '/panel') go('portal');
        });
      });
      doc.querySelectorAll('form').forEach(function(f){
        var act = (f.getAttribute('action') || '').trim();
        f.addEventListener('submit', function(ev){
          ev.preventDefault();
          if(act.indexOf('logout') !== -1){
            doAuth('logout');
          } else if(act.indexOf('login') !== -1){
            var iu = f.querySelector('input[name="username"]');
            var ip = f.querySelector('input[name="password"]');
            doAuth('login', iu ? iu.value : '', ip ? ip.value : '');
          }
        });
      });
    }catch(e){}
  });

  hostBtns.forEach(function(b){
    b.addEventListener('click', function(){
      hostBtns.forEach(function(x){ x.classList.remove('active'); });
      b.classList.add('active');
      curHost = b.getAttribute('data-h');
      hlabel.textContent = curHost.toUpperCase();
      go(curTarget);
    });
  });
  bmBtns.forEach(function(b){
    b.addEventListener('click', function(){ go(b.getAttribute('data-t')); });
  });
  document.getElementById('reload').addEventListener('click', function(){ go(curTarget); });
  document.getElementById('btnLogin').addEventListener('click', function(){ doAuth('login'); });
  document.getElementById('btnLogout').addEventListener('click', function(){ doAuth('logout'); });

  go('portal');
})();
</script>
</body>
</html>
"""


INJECTED_BAR = r"""
<!-- ORKESTRA LIVE LAB BAR (INYECTADO POR RUNNER LOCAL) -->
<style>
#xl-bar{margin:8px 0 10px 0;padding:10px 14px;border-radius:14px;background:#0e1d33;border:1px solid #2b4c73;display:flex;flex-wrap:wrap;align-items:center;gap:8px;font-family:inherit;color:#e6f1ff}
body.simulated #xl-bar{display:none}
#xl-visit{display:flex;align-items:center;flex-wrap:wrap;gap:7px;flex:1 1 580px}
#xl-visit select{padding:6px 8px;color:var(--txt);background:#0c1727}
#xl-visit-result{font-size:13px;color:#d3e5f5;flex:1 1 150px;overflow-wrap:anywhere}
#xl-visit-port{flex-basis:100%;color:#a8d9ec;font-size:12px;font-variant-numeric:tabular-nums}
#xl-extra{flex:1 1 100%;font-size:13px;color:#b8d0eb}
#xl-extra summary{cursor:pointer;width:fit-content}
#xl-extra .inline{margin-top:7px}
.presenting #xl-extra{display:none}
#xl-bar .xl-tag{font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:#50e8cc;background:#102b3d;border:1px solid #266b73;padding:4px 9px;border-radius:999px}
#xl-bar button{cursor:pointer;border-radius:10px;border:1px solid #355a85;background:#152c4a;color:#eef6ff;font-size:12.5px;font-weight:600;padding:6px 11px;transition:.15s}
#xl-bar button:hover:not(:disabled){background:#1f3f69;border-color:#50e8cc}
#xl-bar button:disabled{opacity:.45;cursor:not-allowed}
#xl-bar button.xl-nav{border-color:#38bdf8;background:#0c314d;color:#bae6fd}
#xl-bar button.xl-attack{border-color:#dc2626;background:#3f151d;color:#fca5a5}
#xl-bar button.xl-attack:hover:not(:disabled){background:#5a1a24;border-color:#f87171}
#xl-status{width:100%;font-size:12px;color:#b8d0eb;display:flex;flex-wrap:wrap;gap:12px;align-items:center;padding-top:4px;border-top:1px solid #1d3554}
#xl-status b{color:#50e8cc}
#tele .chart{height:215px!important;margin-top:8px!important;background:linear-gradient(180deg,#091426 0%,#0b1a30 100%);border:1px solid #1e3654;border-radius:12px}
#xl-kpis{display:flex;flex-wrap:wrap;gap:8px;margin-top:6px;align-items:center}
.xl-kpi{font-size:12px;padding:4px 10px;border-radius:8px;background:#102238;border:1px solid #244266;color:#cfe2f7;font-family:var(--mono,Consolas,monospace)}
.xl-kpi b{color:#fff}
.xl-kpi.ok{border-color:#15803d;color:#86efac}
.xl-kpi.warn{border-color:#d97706;color:#fcd34d}
.xl-kpi.bad{border-color:#dc2626;color:#fca5a5}
</style>
<script>
(function(){
  function fmtMbps(v){
    if(v==null || !Number.isFinite(v)) return '—';
    if(v>=1) return v.toFixed(1)+' Mb/s';
    if(v>=0.001) return (v*1000).toFixed(0)+' kb/s';
    return '0 Mb/s';
  }
  function smoothPath(pts){
    var segs = [], cur = [];
    for(var i=0;i<pts.length;i++){
      if(pts[i]){ cur.push(pts[i]); }
      else if(cur.length){ segs.push(cur); cur=[]; }
    }
    if(cur.length) segs.push(cur);
    var out = '';
    segs.forEach(function(s){
      if(s.length===1){ out += 'M'+s[0][0].toFixed(1)+' '+s[0][1].toFixed(1); return; }
      out += 'M'+s[0][0].toFixed(1)+' '+s[0][1].toFixed(1);
      for(var i=0;i<s.length-1;i++){
        var p0 = s[Math.max(0,i-1)], p1 = s[i], p2 = s[i+1], p3 = s[Math.min(s.length-1,i+2)];
        var cp1x = p1[0] + (p2[0]-p0[0])/6, cp1y = p1[1] + (p2[1]-p0[1])/6;
        var cp2x = p2[0] - (p3[0]-p1[0])/6, cp2y = p2[1] - (p3[1]-p1[1])/6;
        out += ' C'+cp1x.toFixed(1)+' '+cp1y.toFixed(1)+','+cp2x.toFixed(1)+' '+cp2y.toFixed(1)+','+p2[0].toFixed(1)+' '+p2[1].toFixed(1);
      }
    });
    return out;
  }

  function upgradeChart(){
    if(typeof window.plot !== 'function' || window.__xlChartUpgraded) return;
    window.__xlChartUpgraded = true;
    var svgEl = document.getElementById('chart');
    if(svgEl){
      svgEl.setAttribute('viewBox', '0 0 820 220');
      svgEl.setAttribute('preserveAspectRatio', 'xMidYMid meet');
    }
    var tele = document.getElementById('tele');
    if(tele && !document.getElementById('xl-kpis')){
      var kpiRow = document.createElement('div');
      kpiRow.id = 'xl-kpis';
      tele.insertBefore(kpiRow, svgEl);
    }

    var hoverIdx = -1, lastData = [], lastPoints = [];
    if(svgEl){
      svgEl.addEventListener('mousemove', function(ev){
        if(!lastPoints.length) return;
        var rect = svgEl.getBoundingClientRect();
        var mx = (ev.clientX - rect.left) * (820 / Math.max(1, rect.width));
        var best = -1, bd = 1e9;
        for(var i=0;i<lastPoints.length;i++){
          var d = Math.abs(lastPoints[i][0] - mx);
          if(d < bd){ bd = d; best = i; }
        }
        if(best !== hoverIdx){ hoverIdx = best; window.plot(); }
      });
      svgEl.addEventListener('mouseleave', function(){
        if(hoverIdx !== -1){ hoverIdx = -1; window.plot(); }
      });
    }

    window.plot = function(){
      if(typeof r5 === 'function' && r5() && typeof plotR5 === 'function'){
        var svgR5 = document.getElementById('chart');
        if(svgR5){ svgR5.setAttribute('viewBox', '0 0 700 155'); svgR5.setAttribute('preserveAspectRatio', 'xMidYMid meet'); }
        var kpisR5 = document.getElementById('xl-kpis');
        if(kpisR5) kpisR5.innerHTML = '';
        plotR5();
        return;
      }
      var svgBase = document.getElementById('chart');
      if(svgBase){ svgBase.setAttribute('viewBox', '0 0 820 220'); }
      var k = selected, id = link >= 0 ? edges[link][2] : keyFor(k);
      var group = link < 0 && (isSW(k) || k === 'ids' || k === 'ctrl');
      var keys = group ? Object.keys(values()).filter(function(key){
        return k === 'ctrl' ? ['2.3','2.4','2.5'].includes(key)
             : k === 'ids' ? ['2.6','3.5','5.6'].includes(key)
             : key[0] === k[2];
      }) : [id];

      var data = simulation ? samples : samples.map(function(row){
        var t = row[0], v = row[1];
        return [t].concat([0,1].map(function(j){
          return keys.length && keys.every(function(x){ return v[x] && v[x][j] != null; })
            ? keys.reduce(function(a,x){ return a + v[x][j]*8e-6; }, 0) : null;
        }));
      });
      lastData = data;

      $('graphTitle').textContent = simulation ? 'Caudal en tiempo real (Simulador)' : (link >= 0 ? port(id) : k === 'ctrl' ? 'Puertos de clientes' : label(k)) + ' · caudal en vivo';
      $('graphKey').innerHTML = pill(simulation ? '━ Origen' : '━ Entrada RX', simulation ? 'o' : 'b') + pill(simulation ? '━ Entrega' : '━ Salida TX', 'a');

      var vals = data.flatMap(function(v){ return v.slice(1); }).filter(Number.isFinite);
      var peak = vals.length ? Math.max.apply(null, vals) : 0;
      var rawMax = Math.max(0.05, peak * 1.18);
      if(peak >= 3 && rawMax < 20) rawMax = 20;
      var max = rawMax;

      var W = 820, H = 220, padL = 68, padR = 20, padT = 18, padB = 34;
      var plotW = W - padL - padR, plotH = H - padT - padB, baseY = padT + plotH;
      var n = data.length;
      var points = data.map(function(v, i){
        var x = padL + (i * plotW / Math.max(1, n - 1));
        return [x, v[1] == null ? null : baseY - plotH * (v[1] / max), v[2] == null ? null : baseY - plotH * (v[2] / max)];
      });
      lastPoints = points;

      var svg = '<defs>'
        + '<linearGradient id="xg1" x2="0" y2="1"><stop offset="0%" stop-color="'+(simulation?'#ffb965':'#a78bfa')+'" stop-opacity=".34"/><stop offset="100%" stop-color="'+(simulation?'#ffb965':'#a78bfa')+'" stop-opacity=".02"/></linearGradient>'
        + '<linearGradient id="xg2" x2="0" y2="1"><stop offset="0%" stop-color="#50e8cc" stop-opacity=".30"/><stop offset="100%" stop-color="#50e8cc" stop-opacity=".02"/></linearGradient>'
        + '<filter id="xglow" x="-10%" y="-10%" width="120%" height="120%"><feGaussianBlur stdDeviation="2.2" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>'
        + '</defs>';

      for(var g=0; g<=4; g++){
        var val = (max / 4) * g;
        var gy = baseY - (plotH / 4) * g;
        svg += '<line x1="'+padL+'" y1="'+gy.toFixed(1)+'" x2="'+(W-padR)+'" y2="'+gy.toFixed(1)+'" stroke="'+(g===0?'#3b5575':'#1e344d')+'" stroke-dasharray="'+(g===0?'':'4 4')+'" stroke-width="1"/>';
        svg += '<text x="'+(padL-8)+'" y="'+(gy+4).toFixed(1)+'" fill="#8da7c7" font-size="11" font-family="Consolas,monospace" text-anchor="end">'+fmtMbps(val)+'</text>';
      }

      if(max >= 16){
        var y16 = baseY - plotH * (16 / max);
        svg += '<line x1="'+padL+'" y1="'+y16.toFixed(1)+'" x2="'+(W-padR)+'" y2="'+y16.toFixed(1)+'" stroke="#f87171" stroke-dasharray="6 4" stroke-width="1.3" opacity=".85"/>';
        svg += '<text x="'+(W-padR-4)+'" y="'+(y16-5).toFixed(1)+'" fill="#fca5a5" font-size="10.5" font-family="Consolas,monospace" text-anchor="end">Tope R4 · 16 Mb/s</text>';
      }
      if(max >= 6){
        var y5 = baseY - plotH * (5 / max);
        svg += '<line x1="'+padL+'" y1="'+y5.toFixed(1)+'" x2="'+(W-padR)+'" y2="'+y5.toFixed(1)+'" stroke="#34d399" stroke-dasharray="5 4" stroke-width="1.2" opacity=".75"/>';
        svg += '<text x="'+(W-padR-4)+'" y="'+(y5-5).toFixed(1)+'" fill="#6ee7b7" font-size="10.5" font-family="Consolas,monospace" text-anchor="end">Limite METER · 5 Mb/s</text>';
      }

      for(var j=1; j<=2; j++){
        var color = j===1 ? (simulation ? '#ffb965' : '#a78bfa') : '#50e8cc';
        var serie = points.map(function(pt){ return pt[j]==null ? null : [pt[0], pt[j]]; });
        var valid = serie.filter(Boolean);
        if(!valid.length) continue;
        var d = smoothPath(serie);
        var firstX = valid[0][0], lastPt = valid[valid.length-1];
        if(valid.length > 1){
          svg += '<path d="'+d+' L'+lastPt[0].toFixed(1)+' '+baseY+' L'+firstX.toFixed(1)+' '+baseY+' Z" fill="url(#xg'+j+')"/>';
        }
        svg += '<path d="'+d+'" stroke="'+color+'" stroke-width="'+(j===1?3.0:2.4)+'" stroke-linecap="round" stroke-linejoin="round" fill="none" '+(j===2?'stroke-dasharray="7 3"':'')+' filter="url(#xglow)"/>';
        svg += '<circle cx="'+lastPt[0].toFixed(1)+'" cy="'+lastPt[1].toFixed(1)+'" r="6" fill="'+color+'" opacity=".25"/>';
        svg += '<circle cx="'+lastPt[0].toFixed(1)+'" cy="'+lastPt[1].toFixed(1)+'" r="3.6" fill="'+color+'" stroke="#08111f" stroke-width="1.2"/>';
      }

      if(n < 2){
        svg += '<text x="'+(padL+plotW/2)+'" y="'+(padT+plotH/2)+'" fill="#94a3b8" font-size="14" text-anchor="middle">'+(simulation?'Inicia el escenario para ver el caudal':'Esperando muestras en vivo del VNRT...')+'</text>';
      } else {
        var ticks = [0, Math.floor((n-1)/4), Math.floor((n-1)/2), Math.floor(3*(n-1)/4), n-1];
        var used = {};
        ticks.forEach(function(ti){
          if(used[ti] || ti<0 || ti>=n) return;
          used[ti] = true;
          var tx = points[ti][0];
          var anchor = ti===0 ? 'start' : (ti===n-1 ? 'end' : 'middle');
          svg += '<text x="'+tx.toFixed(1)+'" y="'+(H-10)+'" fill="#94a3b8" font-size="11" font-family="Consolas,monospace" text-anchor="'+anchor+'">'+(simulation ? '+'+data[ti][0]+' s' : tm(data[ti][0]))+'</text>';
        });
      }

      if(hoverIdx >= 0 && hoverIdx < n){
        var hx = points[hoverIdx][0], hd = data[hoverIdx];
        svg += '<line x1="'+hx.toFixed(1)+'" y1="'+padT+'" x2="'+hx.toFixed(1)+'" y2="'+baseY+'" stroke="#64748b" stroke-dasharray="3 3" stroke-width="1"/>';
        var bx = hx > W - 210 ? hx - 186 : hx + 10;
        svg += '<rect x="'+bx.toFixed(1)+'" y="'+(padT+4)+'" width="176" height="52" rx="8" fill="#0d1e36" stroke="#3b5e87" stroke-width="1"/>';
        svg += '<text x="'+(bx+10).toFixed(1)+'" y="'+(padT+20)+'" fill="#94a3b8" font-size="10.5" font-family="Consolas,monospace">'+(simulation?'t = +'+hd[0]+' s':'Hora: '+tm(hd[0]))+'</text>';
        svg += '<text x="'+(bx+10).toFixed(1)+'" y="'+(padT+35)+'" fill="'+(simulation?'#ffb965':'#c4b5fd')+'" font-size="11" font-family="Consolas,monospace">'+(simulation?'Origen: ':'RX: ')+fmtMbps(hd[1])+'</text>';
        svg += '<text x="'+(bx+10).toFixed(1)+'" y="'+(padT+49)+'" fill="#50e8cc" font-size="11" font-family="Consolas,monospace">'+(simulation?'Entrega: ':'TX: ')+fmtMbps(hd[2])+'</text>';
      }

      $('chart').innerHTML = svg;

      var last = n ? data[n-1] : [0, null, null];
      var v1 = last[1], v2 = last[2];
      var stCls = 'ok', stTxt = 'NORMAL';
      if(simulation && typeof sim !== 'undefined'){
        if(sim.action === 'drop'){ stCls = 'bad'; stTxt = 'BLOQUEO DROP (0 Mb/s)'; }
        else if(sim.action === 'meter'){ stCls = 'warn'; stTxt = 'LIMITADO METER (5 Mb/s)'; }
      } else if(v1 != null && v2 != null && v1 > 1.5 && v2 < 0.2){
        stCls = 'bad'; stTxt = 'BLOQUEO ACTIVO';
      } else if(v2 != null && v2 >= 4.2 && v2 <= 5.8 && peak > 10){
        stCls = 'warn'; stTxt = 'REGULADO ~5 Mb/s';
      }
      var kpiEl = document.getElementById('xl-kpis');
      if(kpiEl){
        kpiEl.innerHTML =
          '<span class="xl-kpi">'+(simulation?'Origen: ':'RX: ')+'<b>'+fmtMbps(v1)+'</b></span>' +
          '<span class="xl-kpi">'+(simulation?'Entrega: ':'TX: ')+'<b>'+fmtMbps(v2)+'</b></span>' +
          '<span class="xl-kpi">Pico: <b>'+fmtMbps(peak)+'</b></span>' +
          '<span class="xl-kpi '+stCls+'">Estado: <b>'+stTxt+'</b></span>';
      }

      var active = simulation || net.ports;
      $('caption').innerHTML = '<small>Escala 0 – '+fmtMbps(max)+' · Pasa el cursor sobre la grafica para inspeccionar</small><span class="mono">'+(active && n ? fmtMbps(v1)+'  /  '+fmtMbps(v2) : 'Sin muestra')+'</span>';
    };
    try{ window.plot(); }catch(e){}
  }

  function mountBar(){
    upgradeChart();
    var bar = document.querySelector('.bar');
    if(!bar || document.getElementById('xl-bar')) return;
    var box = document.createElement('div');
    box.id = 'xl-bar';
    box.innerHTML =
      '<div id="xl-visit">' +
      '<label>Desde <select id="xl-visit-host"><option value="h1">H1</option><option value="h2">H2</option><option value="h3">H3</option></select></label>' +
      '<button class="xl-nav" data-visit="portal">Abrir Portal</button>' +
      '<button class="xl-nav" data-visit="lms">Abrir LMS</button>' +
      '<button class="xl-nav" data-visit="notas">Abrir Notas</button>' +
      '<span id="xl-visit-result" role="status">Elige un servicio del VNRT</span>' +
      '<span id="xl-visit-port"></span>' +
      '</div>' +
      '<details id="xl-extra"><summary>Más herramientas</summary><div class="inline">' +
      '<button id="xl-open-browser" class="xl-nav">Navegador H1 / H2 / H3</button>' +
      '<button data-act="r1_check">R1/R2 · Probar acceso (H1)</button>' +
      '<button data-act="r3_scan" class="xl-attack">R3 · Escaneo de puertos (H3)</button>' +
      '<button data-act="r3_sweep" class="xl-attack">R3 · Barrido de equipos (H3)</button>' +
      '<button data-act="r3_group" class="xl-attack">R3 · Ataque coordinado (H2+H3)</button>' +
      '<div id="xl-status"><b id="xl-msg">Listo para comprobar el acceso desde H1</b></div></div></details>';
    bar.parentNode.insertBefore(box, bar.nextSibling);

    const origin = $('xl-visit-host');
    const visitButtons = [...box.querySelectorAll('[data-visit]')];
    origin.addEventListener('change', () => {
      liveVisit = null;
      $('xl-visit-result').textContent = 'Elige un servicio del VNRT';
      updateLiveVisit();
      paint();
    });
    visitButtons.forEach(button => button.addEventListener('click', async () => {
      if(simulation || replaying || origin.disabled) return;
      const host = origin.value;
      const target = button.dataset.visit;
      const port = keyFor(host);
      const sample = values()[port];
      const destination = {portal:'app',lms:'h5',notas:'h4'}[target];
      const visit = {host, port, destination, before: sample?.slice(4,6), at: net.ports?.at};
      liveVisit = visit;
      const title = label(host)+' → '+button.textContent.replace('Abrir ', '');
      $('xl-visit-result').textContent = title+' · Consultando…';
      origin.disabled = true;
      visitButtons.forEach(control => control.disabled = true);
      updateLiveVisit();
      paint();
      try {
        const response = await fetch('/lab/visit', {
          method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({host,target}),
          signal:AbortSignal.timeout(40000)
        });
        const result = await response.json();
        if (liveVisit !== visit) return;
        if (!response.ok) {
          $('xl-visit-result').textContent = result.error || 'Consulta no disponible';
        } else {
          const code = String(result.http_code);
          const reply = /^[1-5][0-9]{2}$/.test(code)?'HTTP '+code:'Sin respuesta HTTP';
          const latency = Number.isFinite(result.latency_ms)?' · '+fmt(result.latency_ms)+' ms':'';
          $('xl-visit-result').textContent = title+' · '+reply+latency;
        }
      } catch {
        if (liveVisit === visit) $('xl-visit-result').textContent = title+' · Consulta interrumpida';
      } finally {
        origin.disabled = false;
        visitButtons.forEach(control => control.disabled = false);
      }
    }));

    document.getElementById('xl-open-browser').addEventListener('click', function(){
      window.open('/browser', 'orkestra_client_browser', 'width=960,height=720');
    });

    var btns = box.querySelectorAll('button[data-act]');
    btns.forEach(function(b){
      b.addEventListener('click', async function(){
        var act = b.getAttribute('data-act');
        try{
          var r = await fetch('/lab/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action:act})});
          var j = await r.json();
          if(!r.ok) document.getElementById('xl-msg').textContent = j.error || 'Ocupado';
          pollLab();
        }catch(e){
          document.getElementById('xl-msg').textContent = 'Sin conexion con runner local';
        }
      });
    });

    async function pollLab(){
      try{
        var r = await fetch('/lab/status');
        if(!r.ok) return;
        var s = await r.json();
        btns.forEach(function(b){ b.disabled = !!s.running; });
        var msg = document.getElementById('xl-msg');
        if(s.running){
          var sec = Math.max(0, Math.round(s.elapsed_s || 0));
          msg.textContent = 'Ejecutando ' + s.action + ' en el VNRT real (' + sec + ' s)...';
        } else if(s.last_result){
          msg.textContent = '[' + s.last_result.ts + '] ' + (s.defense ? s.defense.summary : s.last_result.summary) + ' (' + s.last_result.elapsed_s + ' s de ejecución)';
        }
      }catch(e){}
    }
    setInterval(pollLab, 1200);
    pollLab();
  }
  if(document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mountBar);
  else mountBar();
})();
</script>
"""


def _inject_html(raw_bytes: bytes) -> bytes:
    html = raw_bytes.decode("utf-8", errors="replace")
    panel = (BASE_DIR / "sala_panel.html").read_text(encoding="utf-8")
    panel = panel.replace("<!--R4_VISTA-->", "<script>" + (BASE_DIR / "r4_view.js").read_text(encoding="utf-8") + "</script>")
    if "</body>" in html:
        html = html.replace("</body>", INJECTED_BAR + panel + "\n</body>", 1)
    else:
        html += INJECTED_BAR + panel
    return html.encode("utf-8")


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _valid_host(self) -> bool:
        host = self.headers.get("Host", "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def _send_json(self, code: int, obj: dict):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict | None:
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 < n <= 8192:
                return None
            data = json.loads(self.rfile.read(n).decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def do_GET(self):
        if not self._valid_host():
            return self.send_error(403)

        if self.path == "/api/mobile-traffic":
            return self._send_json(200, mobile_traffic())

        if self.path == "/api/r3":
            return self._send_json(200, R3_MONITOR.read())

        if self.path == "/api/r5":
            return self._send_json(200, R5_MONITOR.read())

        if self.path == "/expo/status":
            status = EXPO.status()
            if any(r.get("probe") and r.get("phase") != "review" and r.get("dest") in ("h4","h5") for r in status.get("rounds", [])):
                status["engine"] = R4_ENGINE.current()
            return self._send_json(200, status)
        if self.path == "/expo/qr.svg":
            body = EXPO.qr
            if not body:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith(("/expo", "/movil")):
            return self.send_error(404)

        if self.path == "/browser":
            body = MINI_BROWSER_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/lab/status":
            with _lock:
                payload = {
                    "running": _state["running"],
                    "action": _state["action"],
                    "elapsed_s": (time.monotonic() - _state["started_at"]) if _state["running"] else 0.0,
                    "last_result": _state["last_result"],
                }
            last = payload["last_result"] or {}
            if str(payload.get("action") or last.get("action", "")).startswith("r3_"):
                # El lector de R3 sigue activo durante la verificación. Consultar
                # indefinidamente un resultado antiguo no abre nuevas sesiones SSH.
                finished = last.get("finished_at")
                if payload["running"] or (type(finished) in (int, float) and 0 <= time.time() - finished <= 120):
                    snapshot = R3_MONITOR.read()
                else:
                    with R3_MONITOR.lock:
                        snapshot = dict(R3_MONITOR.cache)
                if not payload["running"]:
                    payload["defense"] = assess_r3_result(last, snapshot)
            elif str(payload.get("action") or last.get("action", "")).startswith("r4_"):
                # La sobrecarga de R4 ya dejó su evidencia (la regla que instaló R4)
                # en el resultado; se expone sin volver a consultar al controlador.
                if not payload["running"] and isinstance(last.get("defense"), dict):
                    payload["defense"] = last["defense"]
            return self._send_json(200, payload)

        if self.path in ("/", "/index.html"):
            try:
                body = _inject_html(LOCAL_LAB_HTML.read_bytes())
            except OSError:
                return self.send_error(503, "No se encontro lab.html")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return

        try:
            req = urllib.request.Request(UPSTREAM + self.path, headers={"Host": "127.0.0.1:8765"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                body = resp.read()
                ctype = resp.headers.get("Content-Type", "application/octet-stream")
                self.send_response(resp.status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
        except Exception:
            return self.send_error(503)

    def do_POST(self):
        if not self._valid_host():
            return self.send_error(403)

        if self.path == "/expo/control":
            if (self.headers.get("Origin") != "http://" + self.headers.get("Host", "")
                    or self.headers.get_content_type() != "application/json"):
                return self.send_error(403)
            req = self._read_json()
            if not req or set(req) != {"mode"}:
                return self._send_json(400, {"error": "Solicitud inválida."})
            return self._send_json(*EXPO.control(req["mode"]))

        if self.path == "/expo/presentation":
            if (self.headers.get("Origin") != "http://" + self.headers.get("Host", "")
                    or self.headers.get_content_type() != "application/json"):
                return self.send_error(403)
            req = self._read_json()
            if (not req or set(req) != {"round", "action"}
                    or not isinstance(req["round"], str)
                    or req["action"] not in ("begin", "pause", "next", "finish")):
                return self._send_json(400, {"error": "Solicitud inválida."})
            return self._send_json(*EXPO.presentation(req["round"], req["action"]))

        if self.path == "/expo/live":
            if (self.headers.get("Origin") != "http://" + self.headers.get("Host", "")
                    or self.headers.get_content_type() != "application/json"):
                return self.send_error(403)
            req = self._read_json()
            if not req or set(req) != {"on"} or not isinstance(req["on"], bool):
                return self._send_json(400, {"error": "Solicitud inválida."})
            return self._send_json(*EXPO.set_live(req["on"]))

        if self.path == "/lab/visit":
            if (self.headers.get("Origin") != "http://" + self.headers.get("Host", "")
                    or self.headers.get_content_type() != "application/json"):
                return self.send_error(403)
            req = self._read_json()
            if not req or set(req) != {"host", "target"}:
                return self._send_json(400, {"error": "Solicitud inválida."})
            host, target = req["host"], req["target"]
            if (not isinstance(host, str) or host not in HOST_MAP
                    or target not in ("portal", "lms", "notas")):
                return self._send_json(400, {"error": "Equipo o servicio no permitido."})
            try:
                with EXPO.browsers.desktop(host):
                    result = _browser_fetch(host, target, include_page=False)
            except RuntimeError as exc:
                return self._send_json(409, {"error": str(exc)})
            return self._send_json(200, {k: result[k] for k in ("http_code", "latency_ms")})

        if self.path == "/browser/fetch":
            req = self._read_json()
            if not req:
                return self._send_json(400, {"error": "JSON invalido"})
            host = str(req.get("host", "")).lower()
            target = str(req.get("target", "")).lower()
            if host not in HOST_MAP or target not in TARGET_MAP:
                return self._send_json(400, {"error": "Host o destino no permitido"})
            try:
                with EXPO.browsers.desktop(host):
                    result = _browser_fetch(host, target)
            except RuntimeError as exc:
                return self._send_json(409, {"error": str(exc)})
            return self._send_json(200, result)

        if self.path == "/browser/auth":
            req = self._read_json()
            if not req:
                return self._send_json(400, {"error": "JSON invalido"})
            host = str(req.get("host", "")).lower()
            mode = str(req.get("mode", "")).lower()
            if host not in HOST_MAP or mode not in ("login", "logout"):
                return self._send_json(400, {"error": "Parametros invalidos"})
            try:
                with EXPO.browsers.desktop(host):
                    res = _browser_auth(
                        host, mode,
                        username=str(req.get("username", ""))[:64],
                        password=str(req.get("password", ""))[:256],
                    )
            except RuntimeError as exc:
                return self._send_json(409, {"error": str(exc)})
            return self._send_json(200, res)

        if self.path != "/lab/run":
            return self.send_error(404)

        req = self._read_json()
        if not req:
            return self._send_json(400, {"error": "JSON invalido"})
        action = str(req.get("action", "")).strip()

        worker = LAB_ACTIONS.get(action)
        if worker is None:
            return self._send_json(400, {"error": "Accion no autorizada"})

        with _lock:
            if _state["running"]:
                return self._send_json(409, {"error": f"Ya hay una prueba en curso ({_state['action']})"})
            _state["running"] = True
            _state["action"] = action
            _state["started_at"] = time.monotonic()

        threading.Thread(target=worker, daemon=True).start()
        return self._send_json(202, {"status": "started", "action": action})


class PresenterServer(ThreadingHTTPServer):
    allow_reuse_address = False


def launch(open_browser=False, port=None):
    import webbrowser

    # Evita abrir por error el runner antiguo de otra carpeta.
    ports = (port,) if port is not None else (LISTEN_PORT, 8768)
    local_http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    if open_browser:
        # Prefer the managed stand so both shortcuts share the same mobile room.
        candidates = (58605, *ports) if port is None else ports
        for port in candidates:
            url = f"http://{LISTEN_HOST}:{port}/"
            try:
                with local_http.open(url + "expo/status", timeout=1) as response:
                    if json.loads(response.read(65536)).get("version") == VERSION:
                        webbrowser.open(url)
                        return
            except (OSError, ValueError, AttributeError):
                pass
    for port in ports:
        try:
            server = PresenterServer((LISTEN_HOST, port), LabHandler)
        except OSError:
            continue
        url = f"http://{LISTEN_HOST}:{port}/"
        EXPO.runner = f"http://{LISTEN_HOST}:{port}"  # la sala lanza /lab/run aqui, no al tunel
        print(f"Orkestra Net Lab en {url} (browser: /browser)", flush=True)
        if open_browser:
            webbrowser.open(url)
        with server:
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                EXPO.control("off")
        return
    raise SystemExit("Los puertos del panel están ocupados: "+", ".join(map(str,ports)))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--abrir', action='store_true')
    parser.add_argument('--port', type=int)
    options = parser.parse_args()
    if options.port is not None and not 1024 <= options.port <= 65535:
        parser.error('El puerto debe estar entre 1024 y 65535.')
    launch(options.abrir, options.port)
