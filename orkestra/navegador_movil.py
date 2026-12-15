"""Reservas exclusivas de hosts, independientes de las rondas de evidencia."""
from __future__ import annotations

import math
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

from navegador_remoto import HOSTS, TARGETS, SSHBrowser
from reservas_host import HostBusy, LeaseLost

TURN_TTL, IDLE_TTL = 300, 90


@dataclass
class Seat:
    host: str
    owner: str = ""
    lease: str = ""
    end: float = 0
    seen: float = 0
    phase: str = "free"
    retry: float = 0
    renew_at: float = 0


class Browsers:
    def __init__(self, transport=None, clock=time.monotonic):
        self.transport = transport or SSHBrowser()
        self.clock = clock
        self.lock = threading.Lock()
        self.seats = [Seat(host) for host in HOSTS]
        self.closed = False

    def _owned(self, token):
        return next((s for s in self.seats if s.owner == token), None)

    def _refresh(self, now):
        for seat in self.seats:
            if seat.phase == "external" and now >= seat.retry:
                self._free(seat)

    def _external(self, seat):
        self._free(seat)
        seat.phase, seat.retry = "external", self.clock() + 5

    def status(self, token=None):
        with self.lock:
            now = self.clock()
            self._refresh(now)
            seat = self._owned(token) if token else None
            return {"host": seat.host.upper() if seat else None,
                    "phase": seat.phase if seat else "none",
                    "left": max(0, math.ceil(seat.end - now)) if seat else 0,
                    "available": sum(s.phase == "free" for s in self.seats), "shared": True,
                    "hosts": [{"name": s.host.upper(), "free": s.phase == "free"} for s in self.seats]}

    @contextmanager
    def desktop(self, host):
        """La laptop no usa un host reservado por un visitante, ni viceversa."""
        with self.lock:
            self._refresh(self.clock())
            seat = next(s for s in self.seats if s.host == host)
            if seat.phase != "free":
                raise RuntimeError("Este equipo está reservado para un celular. Usa otro host.")
            seat.phase, seat.lease = "desktop", secrets.token_hex(16)
        try:
            self.transport(host, seat.lease, "desktop_claim")
        except HostBusy:
            with self.lock:
                self._external(seat)
            raise RuntimeError("Este equipo está reservado en otra laptop. Usa otro host.") from None
        except Exception:
            with self.lock:
                seat.phase, seat.retry = "cleaning", self.clock() + 10
            raise RuntimeError("No se pudo comprobar la reserva del host en el laboratorio.") from None
        try:
            yield
        finally:
            try:
                self.transport(host, seat.lease, "release")
            except Exception:
                with self.lock:
                    seat.phase, seat.retry = "cleaning", self.clock() + 10
            else:
                with self.lock:
                    self._free(seat)

    def _claim(self, token, host=None):
        attempted = set()
        while True:
            with self.lock:
                now = self.clock()
                self._refresh(now)
                if self.closed:
                    return 410, {"error": "La sala se cerró."}
                if self._owned(token):
                    return 409, {"error": "Ya tienes un turno. Termínalo antes de pedir otro."}
                free = [s for s in self.seats if s.phase == "free" and s.host not in attempted]
                if host is not None:
                    free = [s for s in free if s.host == host]
                seat = free[0] if free else None
                if not seat:
                    if host is not None:
                        return 409, {"error": f"El equipo {host.upper()} está ocupado o cerrándose. Elige otro."}
                    return 409, {"error": "Los tres equipos están ocupados o cerrándose. Las laptops comparten los mismos puestos; vuelve a intentar cuando se libere uno."}
                attempted.add(seat.host)
                seat.owner, seat.lease = token, secrets.token_hex(16)
                seat.end, seat.seen, seat.phase = now + TURN_TTL, now, "busy"
            try:
                data = self.transport(seat.host, seat.lease, "prepare")
            except HostBusy:
                with self.lock:
                    self._external(seat)
                continue
            except Exception:
                with self.lock:
                    seat.phase, seat.retry = "cleaning", self.clock() + 10
                return 503, {"error": "No se pudo completar la conexión. Comprueba la VPN y el laboratorio desde la laptop."}
            return self._finish(seat, "claim", data, token)

    def request(self, token, action, body):
        if action == "claim":
            host = body.get("host")
            if isinstance(host, str):
                host = host.lower()
            if set(body) - {"host"} or (host is not None and host not in HOSTS):
                return 400, {"error": "Elige un equipo disponible (h1, h2 o h3)."}
            return self._claim(token, host)
        schemas = {"release": set(), "logout": set(), "touch": set(),
                   "fetch": {"target"}, "login": {"username", "password"},
                   "r4_probe": {"target", "profile"}}
        if action not in schemas or set(body) != schemas[action]:
            return 400, {"error": "Opción no disponible."}
        if action == "fetch" and (not isinstance(body["target"], str) or body["target"] not in TARGETS):
            return 400, {"error": "Elige un servicio del campus."}
        if action == "r4_probe" and (body["target"] not in ("lms", "notas") or
                                     body["profile"] not in ("single", "read")):
            return 400, {"error": "Elige una consulta de R4."}
        if action == "login" and (not isinstance(body["username"], str)
                                  or not isinstance(body["password"], str)
                                  or not 1 <= len(body["username"]) <= 64
                                  or not 1 <= len(body["password"]) <= 256):
            return 400, {"error": "Revisa el usuario y la contraseña de demostración."}
        with self.lock:
            now = self.clock()
            if self.closed:
                return 410, {"error": "La sala se cerró."}
            seat = self._owned(token)
            if not seat or seat.phase != "active" or now >= seat.end or now - seat.seen >= IDLE_TTL:
                return 409, {"error": "Tu equipo no está disponible. Espera el cierre o pide otro turno."}
            seat.seen = now
            if action == "touch":
                return 200, {"touched": True}
            seat.phase = "busy"
        try:
            data = self.transport(seat.host, seat.lease, action, **body)
        except LeaseLost:
            with self.lock:
                self._free(seat)
            return 409, {"error": "La reserva venció o pertenece a otro turno. Solicita un equipo nuevamente."}
        except Exception:
            with self.lock:
                # Never offer a host whose preparation or logout was not confirmed.
                seat.phase = "cleaning" if action in ("claim", "release") else "active"
                seat.retry = self.clock() + 10
            return 503, {"error": "No se pudo completar la conexión. Comprueba la VPN y el laboratorio desde la laptop."}
        return self._finish(seat, action, data, token)

    def _finish(self, seat, action, data, token):
        with self.lock:
            if action == "release":
                self._free(seat)
            else:
                seat.phase, seat.seen = "active", self.clock()
                seat.renew_at = self.clock() + 20
            expired = self.closed or self.clock() >= seat.end
            if action != "release" and expired:
                seat.phase = "cleaning"
        if expired and action != "release":
            return 410, {"error": "El turno terminó. Se está cerrando la sesión."}
        return 200, {**data, "browser": self.status(token)}

    def _free(self, seat):
        seat.owner = seat.lease = ""
        seat.end = seat.seen = seat.retry = seat.renew_at = 0
        seat.phase = "free"

    def maintenance(self):
        """El sondeo de estado no prolonga turnos; se limpian incluso sin celular."""
        with self.lock:
            now = self.clock()
            self._refresh(now)
            expired = [s for s in self.seats if
                       (s.phase == "active" and (self.closed or now >= s.end or now - s.seen >= IDLE_TTL))
                       or (s.phase == "cleaning" and now >= s.retry)]
            for seat in expired:
                seat.phase = "busy"
            renew = [(s, s.lease) for s in self.seats
                     if s.phase == "active" and now >= s.renew_at]
            for seat, _ in renew:
                seat.renew_at = now + 20
        for seat in expired:
            try:
                self.transport(seat.host, seat.lease, "release")
            except Exception:
                with self.lock:
                    seat.phase, seat.retry = "cleaning", self.clock() + 15
            else:
                with self.lock:
                    self._free(seat)
        for seat, lease in renew:
            with self.lock:
                if seat.lease != lease or seat.phase != "active":
                    continue
            try:
                self.transport(seat.host, lease, "touch")
            except LeaseLost:
                with self.lock:
                    if seat.lease == lease and seat.phase == "active":
                        self._free(seat)
            except Exception:
                with self.lock:
                    if seat.lease == lease:
                        seat.renew_at = self.clock() + 5

    def close(self):
        with self.lock:
            self.closed = True
            for seat in self.seats:
                if seat.owner:
                    seat.end = 0
        # A separate worker may be finishing an SSH request; it will mark its
        # seat for cleanup before returning. The manager keeps maintenance alive.
