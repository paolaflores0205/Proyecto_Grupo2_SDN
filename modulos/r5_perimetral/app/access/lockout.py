"""R1-03: bloqueo tras N intentos fallidos en una ventana de tiempo.

El portal ya bloquea por terminal (8 fallos en 15 minutos contados en auth_events).
Esta version aplica la misma regla por terminal Y por cuenta, como pide el Lab 7.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Optional, Tuple


@dataclass
class LoginGuard:
    max_failures: int = 8
    window: timedelta = timedelta(minutes=15)
    _events: List[Tuple[datetime, str, str]] = field(default_factory=list)

    def register_failed_attempt(self, username: str, terminal_ip: str, now: datetime) -> None:
        self._events.append((now, (username or "").strip().lower(), terminal_ip))

    def failures(self, now: datetime, username: Optional[str] = None,
                 terminal_ip: Optional[str] = None) -> int:
        since = now - self.window
        name = (username or "").strip().lower() if username is not None else None
        return sum(1 for t, u, ip in self._events
                   if since < t <= now and ((name is not None and u == name)
                                            or (terminal_ip is not None and ip == terminal_ip)))

    def is_locked(self, now: datetime, username: Optional[str] = None,
                  terminal_ip: Optional[str] = None) -> bool:
        """Bloqueado si la cuenta o el terminal acumulan max_failures fallos en la ventana."""
        by_user = username is not None and self.failures(now, username=username) >= self.max_failures
        by_ip = terminal_ip is not None and self.failures(now, terminal_ip=terminal_ip) >= self.max_failures
        return by_user or by_ip
