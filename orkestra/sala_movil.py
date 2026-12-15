"""Sala de la expo: evidencia y navegador acotado a los servicios del campus."""
from __future__ import annotations

import io
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from navegador_movil import Browsers
from r3_evidence import mobile_result
from r4_observation import observe
from r4_probe import probe_result

ROOT = Path(__file__).resolve().parent
PORT = 8767
LOCAL = "127.0.0.1"
DEFAULT_HOTSPOT = "192.168.137.1"
R4_LIMIT = 3
PROBES = {"r4lms": ("lms", "Aula virtual", "h5"),
          "r4notas": ("notas", "Notas", "h4"),
          "r4readlms": ("lms", "Lectura breve del aula virtual", "h5"),
          "r4readnotas": ("notas", "Lectura breve de Notas", "h4")}
PROBE_TTL = 130  # Incluye reserva y limpieza SSH, sin prolongar la consulta HTTPS.
ARCHIVE = tuple(f"r4v0{i}" for i in range(1,6))
CASES = ("r4normal", "r4mix", "r4repeat", "r3", "r3sweep", "r3group",
         "r4meter", "r4", "r5", "r5phish", "r5nosig")
CODE_TTL, PAIR_TTL, ROUND_TTL = 120, 25, 12
IDLE_TTL, SESSION_TTL = 180, 900
# En modo live, los retos de R3, la sobrecarga de R4 y los ataques de R5 lanzan
# ataques reales sobre el VNRT a traves del runner (/lab/run). El turno dura mas
# porque el ataque real tarda (bots.py ~35 s; R4 ~10 s + SSH).
LIVE_ROUND_TTL = 75
# La reproduccion de evidencia dura mas que antes para que se pueda seguir paso a paso.
REPLAY_TTL = 21
STEP_SECONDS = 9
CASE_ACTIONS = {"r3": "r3_scan", "r3sweep": "r3_sweep", "r3group": "r3_group",
                "r4meter": "r4_bulk", "r4": "r4_flood",
                "r5": "r5_attack", "r5phish": "r5_phishing", "r5nosig": "r5_nosig"}
VERSION = "orkestra-sala-12"


def load_cases():
    # La pantalla y el celular comparten la misma evidencia, incluso sin Internet.
    html = (ROOT / "lab.html").read_text(encoding="utf-8")
    match = re.search(r'<script type="application/json" id="casos-orkestra">(.*?)</script>', html, re.S)
    records = json.loads(match[1])
    return {key: records[key] for key in CASES + ARCHIVE}


@dataclass
class Player:
    ip: str
    seen: float
    alias: str
    result: dict | None = None
    notice: str = ""
    result_turn: int = 0


@dataclass
class Ticket:
    case: str
    players: tuple[str, ...]
    started: float = 0
    live: bool = False
    launched: bool = False
    outcome: dict | None = None
    uid: int = 0
    phase: str = "preparation"
    paused_at: float | None = None
    released: bool = False
    origin: str = ""
    query_at: float = 0
    query_end: float = 0
    prior: str = ""
    evidence: str = ""
    response: str = ""
    finished: float | None = None
    transfer: dict | None = None


class Room:
    """Estado acotado en memoria. Cada cambio se serializa bajo un único candado."""

    def __init__(self, host, records, clock=time.monotonic, browsers=None, guided=False):
        self.guided = guided
        self.clock = clock
        self.host, self.records = host, dict(records)
        self.samples = {}
        self.clock_offset = 0.0
        self.reserve_after = 0
        if browsers:
            for key, (_, name, _) in PROBES.items():
                self.records[key] = {"name": name, "steps": [{"title": text} for text in
                    ("Preparación", "Consulta HTTPS", "Resultado del VNRT")]}
        self.preview = host == LOCAL
        self.lock = threading.Lock()
        self.closed = False
        self.players: dict[str, Player] = {}
        self.attempts = {}
        self.visitors = 0
        self.personal = {}
        self.live = False
        self._uid = 0
        self.waiter = None
        self.running = []
        self.queue = deque()
        self.played = 0
        self.serial = secrets.token_hex(6)
        self.code, self.next_code = "", 0
        self.heartbeat = clock()
        self.switches, self.sampled = None, 0
        self.history, self.history_at = None, 0
        self.browsers = browsers

    def browser_request(self, ip, token, action, body):
        with self.lock:
            now = self.clock()
            if self.closed or now - self.heartbeat > IDLE_TTL:
                return 410, {"error": "La sala se cerró."}
            player = self.players.get(token)
            if not player or player.ip != ip:
                return 401, {"error": "Ingresa el código de la pantalla para participar."}
            player.seen = now
        if not self.browsers:
            return 503, {"error": "El navegador no está disponible."}
        result = self.browsers.request(token, action, body)
        with self.lock:
            if self.closed:
                return 410, {"error": "La sala se cerró."}
        return result

    def _advance(self, now):
        if now >= self.next_code:
            old = self.code
            while self.code == old:
                self.code = f"{secrets.randbelow(10000):04d}"
            self.next_code = now + CODE_TTL
        if self.waiter and now >= self.waiter.started + PAIR_TTL:
            self.players[self.waiter.players[0]].notice = "Se acabó el tiempo para formar equipo. Vuelve a intentarlo."
            self.waiter = None
        for ticket in self.running.copy():
            if ticket.released:
                self.played += 1
                self.running.remove(ticket)
                continue
            if self.guided and (ticket.phase != "running" or ticket.paused_at is not None):
                continue
            probe = ticket.case in PROBES
            if probe:
                if ticket.finished is None and now-ticket.started < PROBE_TTL:
                    continue
                if ticket.finished is not None and now < ticket.finished+8:
                    continue
            elif now-ticket.started < self._span(ticket) and not (ticket.live and ticket.outcome is not None):
                continue
            data = self.records[ticket.case]
            if probe:
                ticket.outcome = {"name": data["name"], "live": True, "probe": True,
                                  "reaction": ticket.response or "Resultado de consulta sin confirmar",
                                  "outcome": self._observation(ticket),
                                  "telemetry": self._telemetry(ticket), "transfer": ticket.transfer}
            if ticket.live:
                result = ticket.outcome or {"name": data["name"], "live": True,
                    "outcome": "Sin resultado confirmado dentro del plazo.",
                    "reaction": "Sin medición confirmada"}
            else:
                result = ticket.outcome or {
                    "name": data["name"], "outcome": data["outcome"],
                    "reaction": data["reaction"], "date": data.get("date"),
                }
                result = dict(result, turn=ticket.uid)
            for token in ticket.players:
                self.players[token].result = result
                self.players[token].result_turn = ticket.uid
            if self.guided and self._manual_start(ticket):
                ticket.phase = "review"
            else:
                self.played += 1
                self.running.remove(ticket)
        # Only independent R4 turns can overlap. Never skip the queue head.
        while self.queue:
            ticket = self.queue[0]
            if self.running and (len(self.running)>=R4_LIMIT or
                                 not self._parallel(ticket) or not self._parallel(self.active)):
                break
            if (ticket.case in PROBES and now-self.players[ticket.players[0]].seen <= 45
                    and (now < self.reserve_after or not self.browsers.status()["available"])
                    and not self.browsers.status(ticket.players[0])["host"]):
                break
            self.queue.popleft()
            if any(now-self.players[token].seen > 45 for token in ticket.players):
                for token in ticket.players:
                    self.players[token].notice = "Turno liberado por desconexión. Puedes volver a elegir."
                continue
            ticket.started = now
            if not self.guided or not self._manual_start(ticket):
                ticket.phase = "running"
            self.running.append(ticket)
            if ticket.case in PROBES:
                self._start_probe(ticket)
            if not self.preview:
                for token in ticket.players:
                    self.personal[self.players[token].ip] = now + 2*ROUND_TTL
        for token, player in list(self.players.items()):
            if now - player.seen > SESSION_TTL and not self._ticket(token):
                del self.players[token]
        self.personal = {ip: end for ip, end in self.personal.items() if end > now}

    def _start_probe(self, ticket):
        if not ticket.launched:
            ticket.launched = True
            threading.Thread(target=self._probe, args=(ticket,), daemon=True).start()

    def _telemetry(self, ticket):
        return observe(self.samples, ticket.origin.lower(), PROBES[ticket.case][2],
                       ticket.query_at+self.clock_offset if ticket.query_at else 0,
                       ticket.query_end+self.clock_offset if ticket.query_end else 0,
                       time.time()+self.clock_offset)

    def _probe(self, ticket):
        target, name, _ = PROBES[ticket.case]
        token = ticket.players[0]
        temporary = retry = False
        result = "No se pudo consultar el VNRT"
        with self.lock:
            if self.closed or ticket not in self.running or ticket.phase == "review":
                return
        try:
            state = self.browsers.status(token)
            if not state["host"]:
                token = "probe-" + secrets.token_hex(16)
                status, data = self.browsers.request(token, "claim", {})
                if status != 200:
                    retry = status == 409
                    result = "Reserva no confirmada"
                    return
                temporary = True
                state = data["browser"]
            with self.lock:
                if self.closed or ticket not in self.running or ticket.phase == "review":
                    return
                ticket.origin = state["host"]
                ticket.query_at = time.time()
                ticket.prior = self._measure(ticket, ticket.query_at+self.clock_offset)
            profile = "read" if ticket.case.startswith("r4read") else "single"
            status, data = self.browsers.request(token, "r4_probe", {"target": target, "profile": profile})
            if status == 200:
                transfer = probe_result(data, profile)
                codes = ", ".join(str(r["http_code"]) if r["http_code"] else "sin respuesta" for r in transfer["requests"])
                result = f"HTTP {codes} · {transfer['bytes']} bytes · {transfer['elapsed_ms']} ms"
                with self.lock:
                    ticket.transfer = transfer
            elif status == 409:
                result = "Equipo ocupado o reserva vencida"
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            result = "Consulta interrumpida"
        finally:
            with self.lock:
                ticket.query_end = time.time()
                ticket.response = result
            try:
                if temporary:
                    self.browsers.request(token, "release", {})
            finally:
                with self.lock:
                    if retry and not self.closed and ticket in self.running:
                        self.running.remove(ticket)
                        ticket.response = ""
                        ticket.launched = False
                        if self.guided:
                            ticket.phase = "preparation"
                        self.reserve_after = self.clock()+5
                        index = next((i for i,t in enumerate(self.queue) if t.uid > ticket.uid), len(self.queue))
                        self.queue.insert(index, ticket)
                    else:
                        ticket.finished = self.clock()
                        ticket.outcome = {"name": name, "live": True, "probe": True, "reaction": result,
                                          "outcome": self._observation(ticket)}

    def _observation(self, ticket):
        host = ticket.origin.lower()
        destination = PROBES[ticket.case][2]
        text = (ticket.origin or "Sin equipo") + " → " + destination.upper()
        stamp, ports = self.samples.get("ports", (0, {}))
        port = {"h1":"2.3", "h2":"2.4", "h3":"2.5"}.get(host)
        if port and -4 <= time.time()+self.clock_offset-stamp <= 20 and port in ports:
            rx, tx = ports[port][:2]
            text += f" · SW2 P{port[-1]} total ↑ {rx*8/1e6:.3f} ↓ {tx*8/1e6:.3f} Mb/s"
        if not host:
            return "Buscando equipo disponible"
        if destination == "app":
            return text + " · Control de conectividad"
        now = time.time()+self.clock_offset
        current = self._measure(ticket, now)
        text += " · R4 antes: " + ticket.prior + " · Ahora: " + current
        stamp, events = self.samples.get("events", (0, None))
        if events is not None and -4 <= now-stamp <= 20 and stamp >= ticket.query_at+self.clock_offset:
            # Event times have second precision. Do not attribute a boundary event
            # or a later visitor's activity to this HTTPS request.
            end = min(now, ticket.query_end+self.clock_offset+4 if ticket.query_end else now)
            matched = [r for r in events if r[2:4] == [host,destination]
                       and int(ticket.query_at+self.clock_offset) <= r[0] <= end]
            names = {"detect":"detección", "meter":"METER", "mitigate":"DROP",
                     "mitigate_l7":"mitigación L7", "escalate":"escalamiento",
                     "expire":"expiración", "manual_unblock":"retiro manual"}
            labels = []
            for ts, kind, _, _, verified, _ in sorted(matched, key=lambda r:r[0]):
                label = names[kind]
                if kind in ("meter", "mitigate", "mitigate_l7"):
                    label += " verificado" if verified else " sin confirmar"
                if ts == int(ticket.query_at+self.clock_offset):
                    label += " (mismo segundo de inicio)"
                if label not in labels:
                    labels.append(label)
            if labels:
                ticket.evidence = "Eventos del par · " + " / ".join(labels)
            elif not ticket.evidence and ticket.query_end and stamp >= ticket.query_end+self.clock_offset:
                ticket.evidence = "Sin evento nuevo visible para este par"
        telemetry = self._telemetry(ticket)
        rule = telemetry["rule"]
        proof = (rule["action"]+" observado en SW2" if rule["state"] == "verified" else
                 "Medida de R4 sin confirmar en SW2" if rule["state"] == "unconfirmed" else
                 "Sin medida activa reportada por R4" if rule["state"] == "none" else
                 "Sin lectura reciente de medidas")
        return text + " · " + (ticket.evidence or "Sin historial actualizado para esta consulta") + " · " + proof

    def _measure(self, ticket, now):
        at, rows = self.samples.get("defense", (0, None))
        if rows is None or not -4 <= now-at <= 20:
            return "sin lectura reciente"
        return next((action.upper() for src, dst, action, left in rows
                     if src == ticket.origin.lower() and dst == PROBES[ticket.case][2]
                     and left > max(0,now-at)), "sin medida reportada")

    def ingest_detector(self, detector):
        if not isinstance(detector,dict):
            return
        stamp = detector.get("at")
        if not isinstance(stamp,(int,float)) or not math.isfinite(stamp):
            return
        events = [r for r in (detector.get("history") or [])[:60] if isinstance(r,list) and len(r)==6
                  and type(r[0]) is int and type(r[4]) is bool and r[1] in
                  ("detect","meter","mitigate","mitigate_l7","escalate","expire","manual_unblock")]
        with self.lock:
            if isinstance(detector.get("history"), list):
                self.samples["events"] = stamp, events
            if isinstance(detector.get("alerts"), list):
                self.samples["alerts"] = stamp, detector["alerts"][:100]

    def ingest_r4(self, net, live):
        self.ingest_detector(net.get("detector"))
        flows = net.get("flows")
        with self.lock:
            if (isinstance(flows, dict) and isinstance(flows.get("counts"), dict)
                    and ("2" in flows["counts"] or 2 in flows["counts"])
                    and isinstance(flows.get("rules"), list)):
                self.samples["flows"] = (flows.get("at"), {"rules": flows["rules"][:120]})
            if isinstance(live.get("services"), dict):
                self.samples["services"] = (live.get("at"), live["services"])
            rows = live.get("defense")
            if isinstance(rows, list):
                self.samples["defense"] = (live.get("at"), [row for row in rows
                    if isinstance(row, list) and len(row) == 4 and row[2] in ("meter", "drop")
                    and type(row[3]) in (float, int) and math.isfinite(row[3])])

    @property
    def active(self):
        return self.running[0] if self.running else None

    @staticmethod
    def _parallel(ticket):
        return ticket.case in PROBES or not ticket.live and ticket.case.startswith("r4")

    @staticmethod
    def _manual_start(ticket):
        # El ataque real arranca solo cuando el visitante elige el reto;
        # ya no requiere que el expositor lo confirme desde la laptop.
        return False

    def _eta(self, target, now):
        ends = [max(0,t.started+self._span(t)-now) for t in self.running]
        parallel = bool(self.running and self._parallel(self.active))
        start = 0
        for t in self.queue:
            if ends and (not parallel or not self._parallel(t)):
                start = max(ends)
                ends.clear()
            elif len(ends)>=R4_LIMIT:
                start = min(ends)
                ends = [end for end in ends if end>start]
            if t is target:
                return math.ceil(start)
            ends.append(start+self._span(t))
            parallel = self._parallel(t)
        return 0

    def _ticket(self, token):
        return next((t for t in (self.waiter, *self.running, *self.queue)
                     if t and token in t.players), None)

    def _aliases(self, ticket):
        return " + ".join(self.players[t].alias for t in ticket.players)

    def _round(self, ticket, now):
        current = None
        if ticket:
            case = ticket.case
            data = self.records[case]
            span = self._span(ticket)
            age = (ticket.paused_at if ticket.paused_at is not None else now) - ticket.started
            step = min(len(data["steps"]) - 1, int(age * len(data["steps"]) / span))
            phase = ticket.phase if self.guided else "running"
            if phase == "preparation":
                age, step = 0, 0
            elif phase == "review":
                age = span
                if not ticket.live:
                    step = len(data["steps"]) - 1
            current = {
                "visitor": self._aliases(ticket), "archive": data.get("archive"),
                "id": f"{self.serial}-{ticket.uid}", "case": case, "name": data["name"],
                "step": step, "steps": len(data["steps"]), "title": data["steps"][step]["title"],
                "detail": data["steps"][step].get("detail", ""),
                "left": max(0, math.ceil(span - age)), "live": ticket.live,
                "phase": phase, "paused": ticket.paused_at is not None,
                "guided": self.guided,
                "manual_start": self.guided and self._manual_start(ticket),
                "result": self.players[ticket.players[0]].result if phase == "review" else None,
                "simulated": bool(data.get("simulated")) and not ticket.live,
            }
            if self.guided:
                if phase == "preparation":
                    current.update(title="Listos para comenzar", detail="El expositor explicará la prueba y dará inicio.")
                elif ticket.live:
                    current.update(title="Resultado de la prueba" if phase == "review" else "Prueba en curso",
                                   detail=(current["result"] or {}).get("outcome", "Observa las mediciones del VNRT. Esperando el resultado confirmado."))
            if case in PROBES:
                index = 2 if phase == "review" else 1 if ticket.query_at else 0
                title = ("Listos para consultar el VNRT" if phase == "preparation" else
                         ticket.response or "Consulta HTTPS en curso" if ticket.query_at else "Reservando equipo")
                detail = ("El expositor dará inicio a la consulta." if phase == "preparation" else
                          self._observation(ticket))
                current.update(probe=True, step=index, title=title,
                               detail=detail, origin=ticket.origin, dest=PROBES[case][2],
                               telemetry=self._telemetry(ticket), transfer=ticket.transfer,
                               left=0 if phase in ("preparation", "review") else max(0, math.ceil(span-age)))
                if phase == "review" and current["result"]:
                    current["telemetry"] = current["result"].get("telemetry")
                    current["detail"] = current["result"]["outcome"]
            item = data["steps"][step]
            if data.get("simulated") and "passed" in item and phase != "preparation":
                current["rates"] = [item["h1"] + item["h2"], item["passed"]]
        return current

    def _common(self, now, ticket=None, *, presenter=False):
        own = ticket in self.running
        current = self._round(ticket if own else self.active, now)
        if current and not (own or presenter):
            current["result"] = None
        return {
            "round": current, "queued": len(self.queue), "played": self.played, "live": self.live,
            "r4_available": self.browsers is not None,
            "pair": math.ceil(self.waiter.started + PAIR_TTL - now) if self.waiter else 0,
            "switches": self.switches if now < self.sampled + 20 else None,
            "history": self.history if now < min(self.sampled, self.history_at) + 20 else None,
            "preview": self.preview,
        }

    def presenter(self):
        with self.lock:
            now = self.clock()
            self.heartbeat = now
            self._advance(now)
            return {
                **self._common(now, presenter=True), "rounds": [self._round(t,now) for t in self.running],
                "limit": R4_LIMIT, "mode": "preview" if self.preview else "hotspot",
                "upcoming": [self._aliases(t)+" · "+self.records[t.case]["name"] for t in list(self.queue)[:3]],
                "url": f"http://{self.host}:{PORT}/movil", "code": self.code,
                "rotate": math.ceil(self.next_code - now),
                "online": sum(now - p.seen < 15 for p in self.players.values()),
            }

    def _join(self, ip, code, now):
        tries = self.attempts.setdefault(ip, deque())
        while tries and now - tries[0] >= 60:
            tries.popleft()
        if len(tries) >= 6:
            return 429, {"error": "Espera un minuto antes de volver a ingresar."}
        if type(code) is not str or not re.fullmatch(r"[0-9]{4}", code) or not secrets.compare_digest(code, self.code):
            tries.append(now)
            return 403, {"error": "Revisa el código actual en la pantalla."}
        if not self.preview:
            # Reabrir el navegador no crea un segundo integrante ni salta la espera.
            for token, player in self.players.items():
                if player.ip == ip:
                    player.seen = now
                    return 200, {"token": token}
        if len(self.players) >= 128:
            return 429, {"error": "La sala está llena. Inténtalo en unos minutos."}
        token = secrets.token_urlsafe(24)
        self.visitors += 1
        self.players[token] = Player(ip, now, f"Visitante {self.visitors:02d}")
        return 200, {"token": token}

    def _choose(self, token, case, now):
        if (not isinstance(case, str) or case not in self.records or
                (self.browsers and case.startswith("r4") and case not in PROBES
                 and case not in ARCHIVE and case not in CASE_ACTIONS)):
            return 400, {"error": "Elige uno de los retos de la pantalla."}
        player = self.players[token]
        if self._ticket(token) or self.personal.get(player.ip, 0) > now:
            return 409, {"error": "Espera a que termine tu turno."}
        player.result, player.notice = None, ""
        if case == "r3group":
            if not self.waiter:
                self.waiter = self._make(case, (token,), now)
                return None
            self.queue.append(self._make(case, (*self.waiter.players, token)))
            self.waiter = None
        else:
            self.queue.append(self._make(case, (token,)))
        self._advance(now)
        return None

    def _make(self, case, players, started=0):
        self._uid += 1
        return Ticket(case, players, started,
                      live=case in PROBES or self.live and case in CASE_ACTIONS, uid=self._uid)

    def _span(self, ticket):
        if ticket and ticket.case in PROBES:
            return PROBE_TTL
        if ticket and ticket.live:
            return LIVE_ROUND_TTL
        return len(self.records[ticket.case]["steps"]) * STEP_SECONDS if self.guided else REPLAY_TTL

    def presentation(self, uid, action):
        with self.lock:
            now = self.clock()
            self.heartbeat = now
            self._advance(now)
            t = next((item for item in self.running if uid == f"{self.serial}-{item.uid}"), None)
            if not self.guided or not t:
                return 409, {"error": "El turno cambió. Actualiza el panel."}
            if action == "begin" and t.phase == "preparation":
                t.phase, t.started = "running", now
                if t.case in PROBES:
                    self._start_probe(t)
            elif action == "pause" and t.phase == "running" and not t.live:
                if t.paused_at is None:
                    t.paused_at = now
                else:
                    t.started += now - t.paused_at
                    t.paused_at = None
            elif action == "next" and t.phase == "running" and not t.live:
                reference = t.paused_at if t.paused_at is not None else now
                step = int((reference - t.started) / STEP_SECONDS) + 1
                t.started = reference - step * STEP_SECONDS
                if step >= len(self.records[t.case]["steps"]):
                    t.paused_at = None
            elif action == "finish" and t.phase == "review":
                t.released = True
            else:
                return 409, {"error": "Ese control no está disponible en esta etapa."}
            self._advance(now)
            return 200, {}

    def set_live(self, flag):
        """El expositor decide si los retos de R3 lanzan ataques reales sobre el VNRT."""
        with self.lock:
            self.live = bool(flag)

    def claim_launch(self):
        """Devuelve (uid, accion) si hay un turno live sin lanzar aun; lo marca lanzado."""
        with self.lock:
            t = self.active
            if t and t.live and not t.launched and not self.closed and (not self.guided or t.phase == "running"):
                action = CASE_ACTIONS.get(t.case)
                if action:
                    t.launched = True
                    return t.uid, action
        return None

    def complete_launch(self, uid, outcome):
        """El lanzador entrega el resultado real del ataque y cierra el turno."""
        with self.lock:
            t = self.active
            if t and t.uid == uid:
                t.outcome = outcome or {}
                self._advance(self.clock())

    def request(self, ip, token, path, body):
        with self.lock:
            now = self.clock()
            if self.closed or now - self.heartbeat > IDLE_TTL:
                return 410, {"error": "La sala se cerró."}
            self._advance(now)
            if path == "/movil/entrar" and set(body) == {"code"}:
                return self._join(ip, body["code"], now)
            player = self.players.get(token)
            if not player or player.ip != ip:
                return 401, {"error": "Ingresa el código de la pantalla para participar."}
            player.seen = now
            if path == "/movil/elegir" and set(body) == {"case"}:
                error = self._choose(token, body["case"], now)
                if error:
                    return error
            elif path == "/movil/cancelar" and not body:
                target = self._ticket(token)
                if not target or target in self.running:
                    return 409, {"error": "Este turno ya no está en espera."}
                if target is self.waiter:
                    self.waiter = None
                else:
                    self.queue.remove(target)
                    self._advance(now)
                    for other in target.players:
                        if other != token:
                            self.players[other].notice = "Tu compañero salió de la cola. Elige otro turno."
            elif path != "/movil/estado":
                return 400, {"error": "Opción no disponible."}
            ticket = self._ticket(token)
            state, position = "ready", 0
            if ticket:
                if ticket is self.waiter:
                    state = "pair"
                elif ticket in self.running:
                    state = "play"
                else:
                    state, position = "queue", self.queue.index(ticket) + 1
            return 200, {
                **self._common(now,ticket), "state": state, "position": position,
                "choice": self.records[ticket.case]["name"] if ticket else None,
                "visitor": player.alias,
                "eta": self._eta(ticket, now) if position and not self.guided else 0,
                "resultTurn": player.result_turn,
                "pending": [],
                "wait": max(0, math.ceil(self.personal.get(ip, 0) - now)),
                "cooldowns": {},
                "result": player.result, "notice": player.notice,
                "browser": self.browsers.status(token) if self.browsers else None,
            }


class GuestHandler(BaseHTTPRequestHandler):
    """Lista cerrada de rutas, sin redirecciones ni archivos elegidos por el cliente."""

    def log_message(self, *args):
        pass

    def _reply(self, status, value):
        page = isinstance(value, bytes)
        data = value if page else json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", ("text/html" if page else "application/json") + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; "
                         "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; "
                         "frame-src 'self' about:; base-uri 'none'; form-action 'none'")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve(self):
        host = f"{self.server.server_address[0]}:{self.server.server_address[1]}"
        origin = self.headers.get("Origin")
        post = self.command == "POST"
        if self.headers.get_all("Host") != [host] or ((origin or post) and origin != "http://" + host):
            return self._reply(403, {})
        if not post and self.path in ("/movil", "/movil/"):
            return self._reply(200, self.server.page)
        if not post and self.path == "/movil/portal":
            return self._reply(200, self.server.portal_page)
        browser_routes = tuple("/movil/navegador/" + action for action in
                               ("claim", "release", "fetch", "login", "logout", "touch"))
        valid = ("/movil/entrar", "/movil/elegir", "/movil/cancelar", *browser_routes) if post else ("/movil/estado",)
        if self.path not in valid:
            return self._reply(404, {})
        body = {}
        if post:
            try:
                n = int(self.headers.get("Content-Length", "0"))
                limit = 2048 if self.path in browser_routes else 128
                if not 0 < n <= limit or self.headers.get_content_type() != "application/json":
                    raise ValueError
                body = json.loads(self.rfile.read(n).decode())
                if type(body) is not dict:
                    raise ValueError
            except ValueError:
                return self._reply(400, {"error": "Solicitud inválida."})
        token = self.headers.get("X-Sala", "")[:64]
        if self.path in browser_routes:
            return self._reply(*self.server.room.browser_request(
                self.client_address[0], token, self.path.rsplit("/", 1)[1], body))
        if self.path == "/movil/elegir" and isinstance(body, dict) and body.get("case") == "r4portal":
            return self._reply(400, {"error": "Actualiza la página y elige un caso de R4 sobrecarga."})
        self._reply(*self.server.room.request(self.client_address[0], token, self.path, body))

    do_GET = do_POST = _serve


class GuestServer(ThreadingHTTPServer):
    allow_reuse_address = False
    request_queue_size = 32

    def __init__(self, interface, room, page, portal_page=b"", port=PORT):
        self.network, self.room, self.page, self.portal_page = interface.network, room, page, portal_page
        self.slots = threading.BoundedSemaphore(32)
        super().__init__((str(interface.ip), port), GuestHandler)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def verify_request(self, request, address):
        request.settimeout(4)
        return ipaddress.ip_address(address[0]) in self.network and self.slots.acquire(False)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def hotspot_interface():
    """Solo una interfaz virtual Wi-Fi Direct de Windows que hace de puerta de enlace."""
    if os.name != "nt":
        return None
    query = r"""
    $ErrorActionPreference = 'Stop'
    $adapters = Get-NetAdapter -IncludeHidden | Where-Object {
        $_.Status -eq 'Up' -and $_.InterfaceDescription -like 'Microsoft Wi-Fi Direct Virtual Adapter*'
    }
    foreach ($adapter in $adapters) {
        Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue |
            Where-Object { $_.AddressState -eq 'Preferred' -and $_.PrefixLength -eq 24 } |
            ForEach-Object { $_.IPAddress }
    }
    """
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query],
            capture_output=True, timeout=10, check=True, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        addresses = result.stdout.decode("ascii").split()
        if len(addresses) != 1:
            return None
        interface = ipaddress.IPv4Interface(addresses[0] + "/24")
        if interface.ip == interface.network[1] and any(
            interface.ip in ipaddress.ip_network(cidr) for cidr in ("192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8")
        ):
            return interface
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return None


def qr_for(host):
    if host == LOCAL:
        return None
    if host == DEFAULT_HOTSPOT:
        return (ROOT / "hotspot.svg").read_bytes()
    # Una IP no estándar conserva el enlace manual sin dependencias ni servicios web.
    try:
        import segno
    except ImportError:
        return None
    image = io.BytesIO()
    segno.make_qr(f"http://{host}:{PORT}/movil", error="m").save(
        image, kind="svg", scale=8, light="#fff", dark="#041322", xmldecl=False)
    return image.getvalue()


def switch_sample(data, now):
    """Devuelve sólo el número de switches con pares RX/TX recientes."""
    ports = data.get("ports") or {}
    at = ports.get("at")

    def number(value):
        return type(value) in (float, int) and math.isfinite(value) and value >= 0

    if not number(at) or abs(now - at) > 20:
        return None, 0
    switches = {key[0] for key, pair in ports.get("values", {}).items()
                if re.fullmatch(r"[1-5]\.\d+", key) and isinstance(pair, list)
                and len(pair) >= 2 and all(number(v) for v in pair[:2])}
    return (len(switches), abs(now - at)) if switches else (None, 0)


def history_sample(net, live, now):
    """Mismos criterios que el marcador de la laptop. No se comparten las filas originales."""
    detector = net.get("detector") or {}
    counts, ages = {}, []
    for key, rows, at, size, confirmed in (
        ("r3", live.get("r3"), live.get("at"), 3, lambda row: row[2] == 1),
        ("r4", detector.get("history"), detector.get("at"), 5,
         lambda row: row[1] in ("mitigate", "mitigate_l7") and row[4] == 1),
        ("r5", live.get("r5"), live.get("at"), 6,
         lambda row: row[2] == 2 and row[4] and not row[5]),
    ):
        if (not isinstance(rows, list) or type(at) not in (int, float)
                or not abs(now - at) <= 20
                or any(not isinstance(row, list) or len(row) < size for row in rows)):
            continue
        counts[key] = sum(1 for row in rows if confirmed(row))
        ages.append(abs(now - at))
    return counts or None, max(ages, default=0)


class Manager:
    """Control exclusivo del expositor. No abre ningún puerto hasta su confirmación."""

    def __init__(self, upstream, runner=None, r4_engine=None):
        self.upstream = upstream          # tunel orkestra-live (8765): datos y mini-navegador
        self.runner = runner or upstream  # runner local (8766): /lab/run y /lab/status
        self.r4_engine = r4_engine
        self.lock = threading.Lock()
        self.server = self.qr = None
        self.browsers = Browsers()
        threading.Thread(target=self._maintain_browsers, daemon=True).start()
        threading.Thread(target=self._run_attacks, daemon=True).start()

    def _maintain_browsers(self):
        while True:
            self.browsers.maintenance()
            time.sleep(1)

    def _status(self):
        status = self.server.room.presenter() if self.server else {"mode": "off", "live": False}
        return {**status, "qr": self.qr is not None, "version": VERSION,
                "browser": self.browsers.status()}

    def status(self):
        with self.lock:
            return self._status()

    def set_live(self, flag):
        """Interruptor del expositor: los retos de R3 lanzan ataques reales o solo reproducen."""
        with self.lock:
            if not self.server:
                return 409, {"error": "Abre la sala primero."}
            self.server.room.set_live(bool(flag))
            return 200, self._status()

    def presentation(self, uid, action):
        with self.lock:
            if not self.server:
                return 409, {"error": "Abre la sala primero."}
            status, data = self.server.room.presentation(uid, action)
            return (status, self._status()) if status == 200 else (status, data)

    def _run_attacks(self):
        """Unico lanzador: toma el turno live activo y pide el ataque real al runner."""
        http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while True:
            server = self.server
            room = server.room if server else None
            job = room.claim_launch() if room else None
            if not job:
                time.sleep(0.5)
                continue
            uid, action = job
            room.complete_launch(uid, self._launch(http, action))

    def _launch(self, http, action):
        payload = json.dumps({"action": action}).encode()
        for _ in range(6):  # reintenta si el runner esta ocupado (409)
            try:
                request = urllib.request.Request(
                    self.runner + "/lab/run", data=payload,
                    headers={"Content-Type": "application/json"}, method="POST")
                with http.open(request, timeout=10) as response:
                    json.loads(response.read(100_000))
                break
            except urllib.error.HTTPError as exc:
                if exc.code == 409:
                    time.sleep(3)
                    continue
                return {"name": "Ataque real", "live": True, "outcome": "El laboratorio rechazó la prueba.", "reaction": "—"}
            except (OSError, HTTPException, ValueError):
                return {"name": "Ataque real", "live": True, "outcome": "No se pudo contactar al laboratorio.", "reaction": "—"}
        else:
            return {"name": "Ataque real", "live": True, "outcome": "El laboratorio sigue ocupado. Inténtalo luego.", "reaction": "—"}
        deadline = time.monotonic() + 70
        while time.monotonic() < deadline:
            time.sleep(1.2)
            try:
                with http.open(self.runner + "/lab/status", timeout=4) as response:
                    status = json.loads(response.read(100_000))
            except (OSError, HTTPException, ValueError):
                continue
            if not status.get("running"):
                last = status.get("last_result") or {}
                if last.get("action") == action:
                    evidence = status.get("defense")
                    if isinstance(evidence, dict) and evidence.get("state") == "pending":
                        continue
                    return mobile_result(last, evidence)
                break
        return {"name": "Ataque real en el VNRT", "live": True,
                "outcome": "No se confirmó el resultado de ejecución dentro del plazo. Detección y mitigación sin confirmar.",
                "reaction": "Sin tiempo de mitigación confirmado"}

    def _stop(self):
        if self.server:
            server, self.server, self.qr = self.server, None, None
            with server.room.lock:
                server.room.closed = True
                server.room.players.clear()
                server.room.queue.clear()
                server.room.waiter = None
                server.room.running.clear()
            self.browsers.close()
            server.shutdown()
            server.server_close()

    def control(self, mode):
        with self.lock:
            if mode == "off":
                self._stop()
                return 200, self._status()
            if mode not in ("preview", "hotspot"):
                return 400, {"error": "Modo no disponible."}
            if self.server:
                return 409, {"error": "Apaga la sala actual antes de abrir otra."}
            interface = ipaddress.IPv4Interface(LOCAL + "/32") if mode == "preview" else hotspot_interface()
            if not interface:
                return 409, {"error": "Activa Zona con cobertura inalámbrica móvil en Windows y vuelve a pulsar «Usar mi hotspot». También puedes ensayar aquí."}
            try:
                room = Room(str(interface.ip), load_cases(), browsers=self.browsers, guided=True)
                page = (ROOT / "movil.html").read_text(encoding="utf-8").replace(
                    "<!--NAVEGADOR_MOVIL-->", (ROOT / "navegador_panel_movil.html").read_text(encoding="utf-8")).replace(
                    "<!--R4_VISTA-->", "<script>" + (ROOT / "r4_view.js").read_text(encoding="utf-8") + "</script>").encode()
                portal_page = (ROOT / "portal_movil.html").read_text(encoding="utf-8").encode()
                qr = qr_for(room.host)
                server = GuestServer(interface, room, page, portal_page)
            except OSError:
                return 503, {"error": "No pude abrir la sala. Comprueba los archivos y si otra ventana ya usa el puerto 8767."}
            self.server, self.qr = server, qr
            with self.browsers.lock:
                self.browsers.closed = False
            threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True).start()
            threading.Thread(target=self._watch, args=(server,), daemon=True).start()
            return 200, self._status()

    def _watch(self, server):
        # Lecturas compartidas por sala, nunca una consulta al laboratorio por visitante.
        room, recheck = server.room, time.monotonic() + 25
        local_http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def read(path):
            with local_http.open(self.upstream + path, timeout=3) as response:
                return json.loads(response.read(1_000_000))

        while not room.closed:
            now = time.monotonic()
            missing = False
            if not room.preview and now >= recheck:
                current = hotspot_interface()
                missing = not current or str(current.ip) != room.host
                recheck = now + 25
            if missing or now - room.heartbeat > IDLE_TTL:
                with self.lock:
                    if server is self.server and (missing or now - room.heartbeat > IDLE_TTL):
                        self._stop()
                return
            try:
                net = read("/api/map")
                remote = net.get("now")
                if isinstance(remote,(float,int)) and math.isfinite(remote):
                    with room.lock:
                        room.clock_offset = remote - time.time()
                room.ingest_detector(net.get("detector"))
                count, age = switch_sample(net, time.time()+room.clock_offset)
                if count:
                    with room.lock:
                        room.switches, room.sampled = count, time.monotonic() - age
                        room.samples["ports"] = (net["ports"]["at"], {
                            k: v[:2] for k,v in net["ports"]["values"].items()
                            if k in ("2.3", "2.4", "2.5") and isinstance(v,list) and len(v)>=2
                            and all(type(x) in (int,float) and math.isfinite(x) and x>=0 for x in v[:2])})
                live = read("/api/live")
                room.ingest_r4(net, live)
                history, age = history_sample(net, live, time.time()+room.clock_offset)
                with room.lock:
                    room.history, room.history_at = history, time.monotonic() - age
            except (OSError, HTTPException, ValueError, AttributeError, TypeError, OverflowError):
                pass  # La última muestra caduca por sí sola. El juego sigue sin túnel.
            with room.lock:
                probing = any(t.case in PROBES and t.phase != "review" for t in room.running)
            if probing and self.r4_engine:
                sample = self.r4_engine.current()
                if sample:
                    with room.lock:
                        room.samples["engine"] = sample["at"], sample
            time.sleep(4)
