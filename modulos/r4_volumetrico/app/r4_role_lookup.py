#!/usr/bin/env python3
"""Consulta de solo lectura (least-privilege) del rol activo R1/R2 desde MySQL sdn_g2.

Degradación segura: si falta el archivo de credenciales, pymysql o MySQL no responde,
devuelve None sin interrumpir jamás el bucle de detección de sdn-r4.
"""
from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Callable, Dict, Optional

try:
    import pymysql
except ImportError:
    pymysql = None


class RoleLookup:
    """Caché de corta duración (2 s) de terminal_ip -> role_code activo en sdn_g2."""

    def __init__(
        self,
        config_path: Optional[str] = None,
        *,
        ttl_s: float = 2.0,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.config_path = Path(config_path) if config_path else None
        self.ttl_s = float(ttl_s)
        self.clock = clock or time.monotonic
        self._cache: Dict[str, str] = {}
        self._cached_at: float = -1e9
        self._db_cfg: Optional[dict] = None
        if self.config_path and self.config_path.is_file():
            try:
                self._db_cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
            except Exception:
                self._db_cfg = None

    def _refresh(self) -> Dict[str, str]:
        if not self._db_cfg or pymysql is None:
            return {}
        conn = None
        try:
            conn = pymysql.connect(
                host=self._db_cfg.get("host", "127.0.0.1"),
                port=int(self._db_cfg.get("port", 3306)),
                user=self._db_cfg["db_user"],
                password=self._db_cfg["db_password"],
                database=self._db_cfg.get("database", "sdn_g2"),
                charset="utf8mb4",
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=True,
                connect_timeout=2,
                read_timeout=2,
                write_timeout=2,
            )
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT s.terminal_ip, r.code AS role_code "
                    "FROM sessions s JOIN roles r ON r.id = s.role_id "
                    "WHERE s.revoked_at IS NULL AND s.expires_at > UTC_TIMESTAMP(6)"
                )
                rows = cur.fetchall()
            return {
                str(r["terminal_ip"]): str(r["role_code"]).strip().lower()
                for r in rows
                if r.get("terminal_ip") and r.get("role_code")
            }
        except Exception:
            return {}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def active_roles(self) -> Dict[str, str]:
        now = self.clock()
        if (now - self._cached_at) >= self.ttl_s:
            self._cache = self._refresh()
            self._cached_at = now
        return dict(self._cache)

    def get_role(self, terminal_ip: str) -> Optional[str]:
        if not terminal_ip:
            return None
        return self.active_roles().get(str(terminal_ip).strip())


class StaticRoleLookup:
    """Sustituto determinista en memoria para pruebas unitarias (sin MySQL)."""

    def __init__(self, mapping: Optional[Dict[str, str]] = None) -> None:
        self._mapping = {k: v.strip().lower() for k, v in (mapping or {}).items()}

    def active_roles(self) -> Dict[str, str]:
        return dict(self._mapping)

    def get_role(self, terminal_ip: str) -> Optional[str]:
        return self._mapping.get(str(terminal_ip).strip())
