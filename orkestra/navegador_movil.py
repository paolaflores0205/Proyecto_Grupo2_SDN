"""Reservas exclusivas de hosts, independientes de las rondas de evidencia."""
from __future__ import annotations

import math
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

from navegador_remoto import HOSTS, TARGETS, SSHBrowser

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


class Browsers:
    def __init__(self, transport=None, clock=time.monotonic):
        self.transport = transport or SSHBrowser()
        self.clock = clock
        self.lock = threading.Lock()
        self.seats = [Seat(host) for host in HOSTS]
        self.closed = False

    def _owned(self, token):
        return next((s for s in self.seats if s.owner == token), None)

    def status(self, token=None):
        with self.lock:
            now = self.clock()
            seat = self._owned(token) if token else None
            return {"host": seat.host.upper() if seat else None,
                    "phase": seat.phase if seat else "none",
                    "left": max(0, math.ceil(seat.end - now)) if seat else 0,
                    "available": sum(s.phase == "free" for s in self.seats)}

    @contextmanager
    def desktop(self, host):
        """La laptop no usa un host reservado por un visitante, ni viceversa."""
        with self.lock:
            seat = next(s for s in self.seats if s.host == host)
            if seat.phase != "free":
                raise RuntimeError("Este equipo está reservado para un celular. Usa otro host.")
            seat.phase = "desktop"
        try:
            yield
        finally:
            with self.lock:
                seat.phase = "free"

    def request(self, token, action, body):
        schemas = {"claim": set(), "release": set(), "logout": set(), "touch": set(),
                   "fetch": {"target"}, "login": {"username", "password"}}
        if action not in schemas or set(body) != schemas[action]:
            return 400, {"error": "Opción no disponible."}
        if action == "fetch" and (not isinstance(body["target"], str) or body["target"] not in TARGETS):
            return 400, {"error": "Elige un servicio del campus."}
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
            if action == "claim":
                if seat:
                    return 409, {"error": "Ya tienes un turno. Termínalo antes de pedir otro."}
                seat = next((s for s in self.seats if s.phase == "free"), None)
                if not seat:
                    return 409, {"error": "Los tres equipos están ocupados. Inténtalo cuando termine un turno."}
                seat.owner, seat.lease = token, secrets.token_hex(16)
                seat.end, seat.seen = now + TURN_TTL, now
                operation = "prepare"
            else:
                if not seat or seat.phase != "active" or now >= seat.end or now - seat.seen >= IDLE_TTL:
                    return 409, {"error": "Tu equipo no está disponible. Espera el cierre o pide otro turno."}
                seat.seen = now
                if action == "touch":
                    return 200, {"touched": True}
                operation = action
            seat.phase = "busy"
        try:
            data = self.transport(seat.host, seat.lease, operation, **body)
        except Exception:
            with self.lock:
                # Never offer a host whose preparation or logout was not confirmed.
                seat.phase = "cleaning" if action in ("claim", "release") else "active"
                seat.retry = self.clock() + 10
            return 503, {"error": "No se pudo completar la conexión. Comprueba la VPN y el laboratorio desde la laptop."}
        with self.lock:
            if action == "release":
                self._free(seat)
            else:
                seat.phase, seat.seen = "active", self.clock()
            expired = self.closed or self.clock() >= seat.end
            if action != "release" and expired:
                seat.phase = "cleaning"
        if expired and action != "release":
            return 410, {"error": "El turno terminó. Se está cerrando la sesión."}
        return 200, {**data, "browser": self.status(token)}

    def _free(self, seat):
        seat.owner = seat.lease = ""
        seat.end = seat.seen = seat.retry = 0
        seat.phase = "free"

    def maintenance(self):
        """El sondeo de estado no prolonga turnos; se limpian incluso sin celular."""
        with self.lock:
            now = self.clock()
            expired = [s for s in self.seats if
                       (s.phase == "active" and (self.closed or now >= s.end or now - s.seen >= IDLE_TTL))
                       or (s.phase == "cleaning" and now >= s.retry)]
            for seat in expired:
                seat.phase = "busy"
        for seat in expired:
            try:
                self.transport(seat.host, seat.lease, "release")
            except Exception:
                with self.lock:
                    seat.phase, seat.retry = "cleaning", self.clock() + 15
            else:
                with self.lock:
                    self._free(seat)

    def close(self):
        with self.lock:
            self.closed = True
            for seat in self.seats:
                if seat.owner:
                    seat.end = 0
        # A separate worker may be finishing an SSH request; it will mark its
        # seat for cleanup before returning. The manager keeps maintenance alive.
