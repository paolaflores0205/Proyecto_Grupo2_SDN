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

ROOT = Path(__file__).resolve().parent
PORT = 8767
LOCAL = "127.0.0.1"
DEFAULT_HOTSPOT = "192.168.137.1"
CASES = ("r3", "r3sweep", "r3group", "r4meter", "r4", "r5", "r5phish", "r5nosig")
CODE_TTL, PAIR_TTL, ROUND_TTL = 120, 25, 12
IDLE_TTL, SESSION_TTL = 180, 900
# En modo live, los retos de R3 y R5 lanzan ataques reales sobre el VNRT a traves del
# runner (/lab/run). El turno dura mas porque el ataque real tarda (bots.py ~35 s).
LIVE_ROUND_TTL = 75
# La reproduccion de evidencia dura mas que antes para que se pueda seguir paso a paso.
REPLAY_TTL = 21
CASE_ACTIONS = {
    "r3": "r3_scan",
    "r3sweep": "r3_sweep",
    "r3group": "r3_group",
    "r5": "r5_attack",
    "r5phish": "r5_phishing",
    "r5nosig": "r5_nosig",
}
VERSION = "orkestra-sala-6"


def load_cases():
    # La pantalla y el celular comparten la misma evidencia, incluso sin Internet.
    html = (ROOT / "lab.html").read_text(encoding="utf-8")
    match = re.search(r'<script type="application/json" id="casos-orkestra">(.*?)</script>', html, re.S)
    records = json.loads(match[1])
    return {key: records[key] for key in CASES}


@dataclass
class Player:
    ip: str
    seen: float
    alias: str
    result: dict | None = None
    notice: str = ""


@dataclass
class Ticket:
    case: str
    players: tuple[str, ...]
    started: float = 0
    live: bool = False
    launched: bool = False
    outcome: dict | None = None
    uid: int = 0


class Room:
    """Estado acotado en memoria. Cada cambio se serializa bajo un único candado."""

    def __init__(self, host, records, clock=time.monotonic, browsers=None):
        self.clock = clock
        self.host, self.records = host, records
        self.preview = host == LOCAL
        self.lock = threading.Lock()
        self.closed = False
        self.players: dict[str, Player] = {}
        self.attempts = {}
        self.visitors = 0
        self.personal = {}
        self.live = False
        self._uid = 0
        self.waiter = self.active = None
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
        if self.active and (now >= self.active.started + self._span(self.active)
                            or (self.active.live and self.active.outcome is not None)):
            case = self.active.case
            data = self.records[case]
            outcome = self.active.outcome
            for token in self.active.players:
                self.players[token].result = outcome or {
                    "name": data["name"], "outcome": data["outcome"],
                    "reaction": data["reaction"], "date": data.get("date"),
                }
            self.played += 1
            self.active = None
        while not self.active and self.queue:
            self.active = self.queue.popleft()
            if any(now-self.players[token].seen > 45 for token in self.active.players):
                for token in self.active.players:
                    self.players[token].notice = "Turno liberado por desconexión. Puedes volver a elegir."
                self.active = None
                continue
            self.active.started = now
            if not self.preview:
                for token in self.active.players:
                    self.personal[self.players[token].ip] = now + 2*ROUND_TTL
        for token, player in list(self.players.items()):
            if now - player.seen > SESSION_TTL and not self._ticket(token):
                del self.players[token]
        self.personal = {ip: end for ip, end in self.personal.items() if end > now}

    def _ticket(self, token):
        return next((t for t in (self.waiter, self.active, *self.queue)
                     if t and token in t.players), None)

    def _aliases(self, ticket):
        return " + ".join(self.players[t].alias for t in ticket.players)

    def _common(self, now):
        current = None
        if self.active:
            case = self.active.case
            data = self.records[case]
            span = self._span(self.active)
            age = now - self.active.started
            step = min(len(data["steps"]) - 1, int(age * len(data["steps"]) / span))
            current = {
                "visitor": self._aliases(self.active),
                "id": f"{self.serial}-{self.played}", "case": case, "name": data["name"],
                "step": step, "steps": len(data["steps"]), "title": data["steps"][step]["title"],
                "detail": data["steps"][step].get("detail", ""),
                "left": math.ceil(span - age), "live": self.active.live,
                "simulated": bool(data.get("simulated")) and not self.active.live,
            }
        return {
            "round": current, "queued": len(self.queue), "played": self.played, "live": self.live,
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
                **self._common(now), "mode": "preview" if self.preview else "hotspot",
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
        if case not in CASES:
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
                      live=self.live and case in CASE_ACTIONS, uid=self._uid)

    def _span(self, ticket):
        if ticket and ticket.live:
            return LIVE_ROUND_TTL
        return REPLAY_TTL

    def set_live(self, flag):
        """El expositor decide si los retos de R3 lanzan ataques reales sobre el VNRT."""
        with self.lock:
            self.live = bool(flag)

    def claim_launch(self):
        """Devuelve (uid, accion) si hay un turno live sin lanzar aun; lo marca lanzado."""
        with self.lock:
            t = self.active
            if t and t.live and not t.launched and not self.closed:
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
                if not target or target is self.active:
                    return 409, {"error": "Este turno ya no está en espera."}
                if target is self.waiter:
                    self.waiter = None
                else:
                    self.queue.remove(target)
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
                elif ticket is self.active:
                    state = "play"
                else:
                    state, position = "queue", self.queue.index(ticket) + 1
            return 200, {
                **self._common(now), "state": state, "position": position,
                "choice": self.records[ticket.case]["name"] if ticket else None,
                "visitor": player.alias,
                "eta": (max(0, math.ceil(self.active.started+self._span(self.active)-now))+
                        (position-1)*REPLAY_TTL) if position and self.active else 0,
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
        self._reply(*self.server.room.request(self.client_address[0], token, self.path, body))

    do_GET = do_POST = _serve


class GuestServer(ThreadingHTTPServer):
    allow_reuse_address = False
    request_queue_size = 32

    def __init__(self, interface, room, page, port=PORT):
        self.network, self.room, self.page = interface.network, room, page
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

    def __init__(self, upstream):
        self.upstream = upstream
        self.lock = threading.Lock()
        self.server = self.qr = None
        self.live = False
        self.browsers = Browsers()
        threading.Thread(target=self._maintain_browsers, daemon=True).start()
        threading.Thread(target=self._run_attacks, daemon=True).start()

    def _maintain_browsers(self):
        while True:
            self.browsers.maintenance()
            time.sleep(1)

    def _status(self):
        status = self.server.room.presenter() if self.server else {"mode": "off"}
        return {**status, "qr": self.qr is not None, "version": VERSION,
                "live": self.live, "browser": self.browsers.status()}

    def status(self):
        with self.lock:
            return self._status()

    def set_live(self, flag):
        """Interruptor del expositor: los retos de R3 lanzan ataques reales o solo reproducen."""
        with self.lock:
            self.live = bool(flag)
            if self.server:
                self.server.room.set_live(self.live)
            return 200, self._status()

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
                    self.upstream + "/lab/run", data=payload,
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
                with http.open(self.upstream + "/lab/status", timeout=4) as response:
                    status = json.loads(response.read(100_000))
            except (OSError, HTTPException, ValueError):
                continue
            if not status.get("running"):
                last = status.get("last_result") or {}
                if last.get("action") == action:
                    return {"name": "Ataque real en el VNRT", "live": True, "date": last.get("ts"),
                            "outcome": last.get("summary", "Prueba terminada."),
                            "reaction": f'{last.get("elapsed_s", "?")} s de principio a fin'}
                break
        return {"name": "Ataque real en el VNRT", "live": True,
                "outcome": "La prueba terminó. Mira el panel R3 y el mapa.", "reaction": "—"}

    def _stop(self):
        if self.server:
            server, self.server, self.qr = self.server, None, None
            with server.room.lock:
                server.room.closed = True
                server.room.players.clear()
                server.room.queue.clear()
                server.room.waiter = server.room.active = None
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
                room = Room(str(interface.ip), load_cases(), browsers=self.browsers)
                page = (ROOT / "movil.html").read_text(encoding="utf-8").replace(
                    "<!--NAVEGADOR_MOVIL-->", (ROOT / "navegador_panel_movil.html").read_text(encoding="utf-8")).encode()
                qr = qr_for(room.host)
                server = GuestServer(interface, room, page)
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
                count, age = switch_sample(net, time.time())
                if count:
                    with room.lock:
                        room.switches, room.sampled = count, time.monotonic() - age
                    history, age = history_sample(net, read("/api/live"), time.time())
                    with room.lock:
                        room.history, room.history_at = history, time.monotonic() - age
            except (OSError, HTTPException, ValueError, AttributeError, TypeError, OverflowError):
                pass  # La última muestra caduca por sí sola. El juego sigue sin túnel.
            time.sleep(4)
