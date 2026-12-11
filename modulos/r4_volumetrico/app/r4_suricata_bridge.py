#!/usr/bin/env python3
"""Fase 3 — Puente de correlación Suricata L7 DoS (formato EVE JSON) para R4 v2.

Lee alertas en formato estándar Suricata EVE JSON desde un archivo JSONL local
(p. ej. /var/lib/sdn-r4/suricata_dos_alerts.jsonl o un tail de eve.json).
- Solo filtra alertas DoS / flood / Slowloris / emerging-dos / CIC-DDoS.
- Aplica TTL configurable (por defecto 60 s) para evitar bloqueos perpetuos por alertas viejas.
- Degradación 100 % segura: si el archivo no existe o contiene líneas corruptas, devuelve None
  sin afectar jamás el bucle de detección volumétrica de sdn-r4.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Callable, Dict, Optional, Tuple


DOS_KEYWORDS = (
    "dos",
    "ddos",
    "flood",
    "slowloris",
    "syn_flood",
    "synack_flood",
    "emerging-dos",
    "volumetric",
    "amplification",
    "cic-ddos",
    "http_flood",
)


@dataclass(frozen=True)
class SuricataDosAlert:
    src_ip: str
    dest_ip: str
    signature: str
    signature_id: int
    category: str
    ts_epoch: float


def _parse_eve_ts(raw_ts: object, fallback_epoch: float) -> float:
    if isinstance(raw_ts, (int, float)):
        return float(raw_ts)
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return fallback_epoch
    s = raw_ts.strip()
    # Suricata EVE format: 2026-11-28T05:15:37.385087+0000 or ISO with Z
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    elif len(s) >= 5 and (s[-5] in ("+", "-")) and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return fallback_epoch


def is_dos_alert(signature: str, category: str, sid: int = 0) -> bool:
    if 9400000 <= int(sid) <= 9409999:
        return True
    haystack = f"{signature} {category}".lower()
    return any(kw in haystack for kw in DOS_KEYWORDS)


class SuricataAlertFeed:
    """Lector de alertas DoS de Suricata EVE JSON con caché TTL corta y degradación segura."""

    def __init__(
        self,
        feed_path: Optional[str] = None,
        *,
        alert_ttl_s: float = 60.0,
        refresh_interval_s: float = 1.0,
        max_tail_bytes: int = 65536,
        wall_clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.feed_path = Path(feed_path) if feed_path else None
        self.alert_ttl_s = float(alert_ttl_s)
        self.refresh_interval_s = float(refresh_interval_s)
        self.max_tail_bytes = int(max_tail_bytes)
        self.wall_clock = wall_clock or time.time
        self._last_refresh: float = -1e9
        self._alerts_by_pair: Dict[Tuple[str, str], SuricataDosAlert] = {}
        self._alerts_by_src: Dict[str, SuricataDosAlert] = {}

    def _reload(self, now_wall: float) -> None:
        self._alerts_by_pair = {}
        self._alerts_by_src = {}
        if not self.feed_path or not self.feed_path.is_file():
            return
        try:
            size = self.feed_path.stat().st_size
            with self.feed_path.open("rb") as fh:
                if size > self.max_tail_bytes:
                    fh.seek(size - self.max_tail_bytes)
                    fh.readline()  # discard partial first line
                lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except Exception:
            return

        cutoff = now_wall - self.alert_ttl_s
        for line in lines:
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get("event_type", "alert") != "alert":
                continue
            alert_obj = rec.get("alert") if isinstance(rec.get("alert"), dict) else {}
            sig = str(alert_obj.get("signature") or rec.get("signature") or "").strip()
            cat = str(alert_obj.get("category") or rec.get("category") or "").strip()
            try:
                sid = int(alert_obj.get("signature_id") or rec.get("signature_id") or 0)
            except (TypeError, ValueError):
                sid = 0
            if not is_dos_alert(sig, cat, sid):
                continue
            src_ip = str(rec.get("src_ip") or "").strip()
            dest_ip = str(rec.get("dest_ip") or "").strip()
            if not src_ip:
                continue
            ts = _parse_eve_ts(rec.get("timestamp") or rec.get("ts_epoch"), now_wall)
            if ts < cutoff:
                continue
            item = SuricataDosAlert(
                src_ip=src_ip,
                dest_ip=dest_ip,
                signature=sig or "SURICATA DOS ALERT",
                signature_id=sid,
                category=cat or "Denial of Service",
                ts_epoch=ts,
            )
            if dest_ip:
                prev = self._alerts_by_pair.get((src_ip, dest_ip))
                if prev is None or item.ts_epoch >= prev.ts_epoch:
                    self._alerts_by_pair[(src_ip, dest_ip)] = item
            prev_s = self._alerts_by_src.get(src_ip)
            if prev_s is None or item.ts_epoch >= prev_s.ts_epoch:
                self._alerts_by_src[src_ip] = item

    def _ensure_fresh(self) -> None:
        now_wall = self.wall_clock()
        if (now_wall - self._last_refresh) >= self.refresh_interval_s:
            self._reload(now_wall)
            self._last_refresh = now_wall

    def get_alert(self, src_ip: str, dest_ip: Optional[str] = None) -> Optional[SuricataDosAlert]:
        if not src_ip:
            return None
        self._ensure_fresh()
        src_ip = str(src_ip).strip()
        if dest_ip:
            dst = str(dest_ip).strip()
            hit = self._alerts_by_pair.get((src_ip, dst))
            if hit is not None:
                return hit
            # Only fall back to src-only alert if that alert had no specific dest_ip
            src_hit = self._alerts_by_src.get(src_ip)
            if src_hit is not None and not src_hit.dest_ip:
                return src_hit
            return None
        return self._alerts_by_src.get(src_ip)

    def active_alerts(self) -> list:
        self._ensure_fresh()
        return [
            {
                "src_ip": a.src_ip,
                "dest_ip": a.dest_ip,
                "signature": a.signature,
                "signature_id": a.signature_id,
                "category": a.category,
                "ts_epoch": a.ts_epoch,
            }
            for a in self._alerts_by_src.values()
        ]


class StaticSuricataFeed:
    """Sustituto determinista en memoria para pruebas unitarias (sin disco)."""

    def __init__(self, alerts: Optional[Dict[str, SuricataDosAlert]] = None) -> None:
        self._alerts = dict(alerts or {})

    def get_alert(self, src_ip: str, dest_ip: Optional[str] = None) -> Optional[SuricataDosAlert]:
        hit = self._alerts.get(str(src_ip).strip())
        if hit is None:
            return None
        if dest_ip and hit.dest_ip and hit.dest_ip != str(dest_ip).strip():
            return None
        return hit

    def active_alerts(self) -> list:
        return [
            {
                "src_ip": a.src_ip,
                "dest_ip": a.dest_ip,
                "signature": a.signature,
                "signature_id": a.signature_id,
                "category": a.category,
                "ts_epoch": a.ts_epoch,
            }
            for a in self._alerts.values()
        ]
