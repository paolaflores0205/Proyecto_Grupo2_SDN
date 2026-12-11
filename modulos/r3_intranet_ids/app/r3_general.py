"""Correlación de alertas internas, decisiones y mitigación temporal de R3."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import sqlite3
import time

from r3_access import (DATA, EDGES, PORT_MIRRORS, PROTECTED, AccessSwitch, KeaLeases,
                       mac_address, read_inventory, verified_port)
from r5 import timestamp


OBSERVATION_SID = 1103001
ICMP_OBSERVATION_SID = 1103002
OBSERVATION_SIDS = {OBSERVATION_SID, ICMP_OBSERVATION_SID}
FAN_IN_THREAT = "ataque_coordinado"
IP_PROTOCOLS = {"TCP": "6", "UDP": "17", "ICMP": "1"}
CAPTURE_INTERFACES = {name for name, _ in EDGES.values()} | set(PORT_MIRRORS.values())


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")


def enrolled_alert(eve, signatures):
    if not isinstance(eve, dict) or eve.get("event_type") != "alert":
        return False
    alert = eve.get("alert")
    sid = alert.get("signature_id") if isinstance(alert, dict) else None
    return type(sid) is int and (sid in OBSERVATION_SIDS or sid in signatures)


@dataclass(frozen=True)
class Observation:
    src: str
    dst: str
    mac: str | None
    port: int | None
    interface: str
    second: float
    sid: int
    protocol: str | None
    src_port: int | None = None

    @classmethod
    def read(cls, eve):
        if any(not isinstance(eve.get(field), str) for field in ("src_ip", "dest_ip")):
            raise ValueError("Dirección IP ausente o inválida")
        source, target = IPv4Address(eve["src_ip"]), IPv4Address(eve["dest_ip"])
        if source not in DATA or target not in DATA or source == target:
            raise ValueError("Evento ajeno a la intranet")
        if any(ip in (DATA.network_address, DATA.broadcast_address) for ip in (source, target)):
            raise ValueError("Evento fuera del tráfico unicast de la intranet")
        interface = eve.get("in_iface")
        if interface not in CAPTURE_INTERFACES:
            raise ValueError("Espejo ajeno al alcance de R3")
        ether = eve.get("ether", {})
        mac = ether.get("src_mac") if isinstance(ether, dict) else None
        sid = eve["alert"]["signature_id"]
        proto = eve.get("proto")
        # ICMP carece de puertos; algunos formatos EVE representan ese campo con cero.
        port = None if sid == ICMP_OBSERVATION_SID else eve.get("dest_port")
        if port is not None and (type(port) is not int or not 1 <= port <= 65535):
            raise ValueError("Puerto de destino inválido")
        if sid == OBSERVATION_SID and (port is None or proto != "TCP"):
            raise ValueError("Observación TCP incompleta")
        if sid == ICMP_OBSERVATION_SID and proto != "ICMP":
            raise ValueError("Observación ICMP inválida")
        # El puerto de origen distingue una conexión nueva de la retransmisión de su SYN.
        source_port = eve.get("src_port")
        if type(source_port) is not int or not 1 <= source_port <= 65535:
            source_port = None
        return cls(str(source), str(target), mac_address(mac) if mac else None, port, interface,
                   timestamp(eve["timestamp"]).timestamp(), sid,
                   IP_PROTOCOLS.get(proto) if isinstance(proto, str) else None, source_port)


class ScanWindow:
    def __init__(self, seconds, port_threshold, host_threshold):
        self.seconds = seconds
        self.port_threshold = port_threshold
        self.host_threshold = host_threshold
        self.entries = {}
        self.latest = float("-inf")

    def feed(self, event):
        self.latest = max(self.latest, event.second)
        cutoff = self.latest - self.seconds
        if event.second < cutoff:
            return None
        key = (event.dst, event.port)
        self.entries[key] = max(event.second, self.entries.get(key, event.second))
        self.entries = {pair: t for pair, t in self.entries.items() if t >= cutoff}
        ports = [t for (target, port), t in self.entries.items() if target == event.dst and port is not None]
        if len(ports) >= self.port_threshold:
            condition = ("escaneo_puertos", min(ports))
        elif len({target for target, _ in self.entries}) >= self.host_threshold:
            condition = ("barrido_hosts", min(self.entries.values()))
        else:
            return None
        self.entries.clear()
        return condition


class FanInWindow:
    """Conexiones de varios orígenes hacia un mismo destino:puerto ("todos a uno").

    Con HTTPS el sensor solo ve metadatos de conexión. Un ataque coordinado se
    distingue de una avalancha legítima porque cada participante abre muchas
    conexiones (per_source) y no solo porque haya muchos orígenes (min_sources).
    """

    def __init__(self, seconds, min_sources, per_source, join_seconds=60):
        self.seconds = seconds
        self.min_sources = min_sources
        self.per_source = per_source
        self.join_seconds = join_seconds
        self.entries = {}
        self.open = {}
        self.seen = {}
        self.latest = float("-inf")

    def feed(self, event, mac):
        """Devuelve (participantes, primer_evento, incidente_abierto) o None.

        Mientras un incidente sigue abierto para ese destino:puerto, un origen que
        alcanza el umbral por su cuenta se incorpora al mismo incidente.
        """
        if event.port is None or event.protocol is None:
            return None
        self.latest = max(self.latest, event.second)
        cutoff = self.latest - self.seconds
        if event.second < cutoff:
            return None
        key = (event.dst, event.port, event.protocol)
        if event.src_port is not None:
            # Se cuentan conexiones, no paquetes: un SYN retransmitido repite el puerto de origen.
            token = (key, mac, event.src_port)
            previous = self.seen.get(token)
            if previous is not None and previous >= cutoff:
                return None
            self.seen[token] = event.second
            if len(self.seen) > 8192:
                self.seen = {k: v for k, v in self.seen.items() if v >= cutoff}
        entries = [e for e in self.entries.get(key, []) if e[0] >= cutoff]
        entries.append((event.second, mac, event.src))
        self.entries[key] = entries
        if len(self.entries) > 1024:
            self.entries = {k: v for k, v in self.entries.items() if v and v[-1][0] >= cutoff}
            self.open = {k: v for k, v in self.open.items() if v["hasta"] >= cutoff}
        counts = {}
        for _, source, _ in entries:
            counts[source] = counts.get(source, 0) + 1
        heavy = {source for source, total in counts.items() if total >= self.per_source}
        incident = self.open.get(key)
        if incident is not None and incident["hasta"] < event.second:
            del self.open[key]
            incident = None
        if not heavy or (incident is None and len(heavy) < self.min_sources):
            return None
        first = incident["primer_evento"] if incident else min(t for t, s, _ in entries if s in heavy)
        last_ip = {source: ip for _, source, ip in entries if source in heavy}
        self.entries[key] = [e for e in entries if e[1] not in heavy]
        return sorted(last_ip.items()), first, incident

    def opened(self, event, incident, first, members):
        self.open[(event.dst, event.port, event.protocol)] = {
            "id": incident, "primer_evento": first, "miembros": members,
            "hasta": event.second + self.join_seconds}


class Journal:
    """Guarda la decisión y el alcance de la regla antes del POST a Floodlight."""

    def __init__(self, folder):
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        self.path = folder / "incidentes.jsonl"
        self.db = sqlite3.connect(folder / "r3.sqlite", isolation_level=None)
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS decisions (
                id TEXT PRIMARY KEY, scope TEXT, verdict TEXT NOT NULL, rule TEXT,
                created REAL NOT NULL, installed INTEGER NOT NULL DEFAULT 0,
                cleanup_at REAL, retired INTEGER NOT NULL DEFAULT 0
            );
            CREATE UNIQUE INDEX IF NOT EXISTS one_active_r3_rule
                ON decisions(scope) WHERE rule IS NOT NULL AND retired=0;
        """)
        # Recupera decisiones persistidas en SQLite si se interrumpió la escritura del JSONL.
        temporary = self.path.with_suffix(".tmp")
        with temporary.open("w", encoding="utf-8") as stream:
            for (text,) in self.db.execute("SELECT verdict FROM decisions ORDER BY rowid"):
                stream.write(text + "\n")
        temporary.replace(self.path)

    def get(self, decision_id):
        row = self.db.execute("SELECT verdict FROM decisions WHERE id=?", (decision_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def active(self, scope):
        return self.db.execute(
            "SELECT 1 FROM decisions WHERE scope=? AND rule IS NOT NULL AND retired=0 LIMIT 1", (scope,)
        ).fetchone() is not None

    def previous_blocks(self, scope, since):
        return self.db.execute(
            "SELECT COUNT(*) FROM decisions WHERE scope=? AND installed=1 AND created>=?", (scope, since)
        ).fetchone()[0]

    def reserve(self, result, now, scope=None, rule=None):
        expires = now + int(rule["hard_timeout"]) if rule else None
        self.db.execute(
            "INSERT INTO decisions(id,scope,verdict,rule,created,cleanup_at) VALUES (?,?,?,?,?,?)",
            (result["id_decision"], scope, json.dumps(result), json.dumps(rule) if rule else None, now, expires),
        )

    def emit(self, result):
        data = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        if result["accion"] == "bloqueo_verificado":
            expiry = timestamp(result["vence_en"]).timestamp()
            self.db.execute(
                "UPDATE decisions SET verdict=?, installed=1, cleanup_at=? WHERE id=?",
                (data, expiry, result["id_decision"]),
            )
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(data + "\n")


class GeneralR3:
    def __init__(self, config, request, folder, *, clock=time.time, backend=None):
        self.request, self.clock = request, clock
        self.inventory = read_inventory(config["hosts"])
        self.ingress_bindings = {b.ingress_mirror: b for b in self.inventory.values() if b.ingress_mirror}
        self.leases = KeaLeases(config["kea_leases"])
        self.mode = config.get("mode", "monitor")
        if self.mode not in ("monitor", "enforce"):
            raise ValueError("Modo R3 inválido")
        self.priority = int(config.get("priority", 30000))
        self.durations = config.get("durations_s", [30, 60, 120])
        if (not 1 <= self.priority <= 65535 or not self.durations
                or any(type(t) is not int or not 1 <= t <= 300 for t in self.durations)
                or self.durations != sorted(set(self.durations))):
            raise ValueError("Prioridad o tiempos de R3 inválidos")
        self.trusted = PROTECTED | {str(IPv4Address(ip)) for ip in config.get("trusted_ips", [])}
        self.signatures = {int(sid): threat for sid, threat in config.get("signatures", {}).items()}
        if OBSERVATION_SIDS.intersection(self.signatures) or any(
                sid <= 0 or not isinstance(threat, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", threat)
                for sid, threat in self.signatures.items()):
            raise ValueError("Mapa de firmas R3 inválido")
        self.alert_only_sids = set(config.get("alert_only_sids", []))
        if any(type(sid) is not int or sid not in self.signatures for sid in self.alert_only_sids):
            raise ValueError("Firma R3 en observación sin amenaza configurada")
        self.window = int(config.get("window_s", 10))
        self.ports = int(config.get("port_threshold", 20))
        self.hosts = int(config.get("host_threshold", 4))
        if not (1 <= self.window <= 120 and 2 <= self.ports <= 128 and 2 <= self.hosts <= 256):
            raise ValueError("Ventana o umbrales de R3 inválidos")
        # Antigüedad máxima de la ubicación en el Device Manager. Con reglas proactivas, Floodlight
        # solo la renueva cuando un paquete del host llega al controlador (p. ej., ARP).
        self.device_age = config.get("device_max_age_s", 300)
        if type(self.device_age) is not int or not 60 <= self.device_age <= 7200:
            raise ValueError("Antigüedad de ubicación de R3 inválida")
        # Correlación "todos a uno": apagada si la configuración no trae el bloque fanin.
        self.fan_in, self.fan_in_alert_only = None, True
        fan_in = config.get("fanin")
        if fan_in is not None:
            seconds = fan_in.get("window_s", self.window)
            sources = fan_in.get("min_sources", 2)
            per_source = fan_in.get("per_source", 30)
            join = fan_in.get("join_s", 60)
            alert_only = fan_in.get("alert_only", True)
            if (any(type(v) is not int for v in (seconds, sources, per_source, join))
                    or type(alert_only) is not bool
                    or not (1 <= seconds <= 120 and 2 <= sources <= 256 and 2 <= per_source <= 10000
                            and 0 <= join <= 600)):
                raise ValueError("Correlación por destino de R3 inválida")
            self.fan_in = FanInWindow(seconds, sources, per_source, join)
            self.fan_in_alert_only = alert_only
        self.windows = {}
        self.journal = Journal(folder)
        self.backends = {
            switch: backend(switch) if backend else AccessSwitch(
                switch, request=request, enable_writes=self.mode == "enforce"
            )
            for switch in EDGES
        }
        self.next_cleanup = 0

    def process(self, eve):
        if not enrolled_alert(eve, self.signatures):
            return {"status": "IGNORED"}
        event = Observation.read(eve)
        now = self.clock()
        if not -5 <= now - event.second <= 120:
            return {"status": "STALE"}
        ingress = self.ingress_bindings.get(event.interface)
        if event.interface in PORT_MIRRORS.values() and ingress is None:
            return {"status": "UNBOUND_CAPTURE"}
        binding = ingress or self.inventory.get(event.mac)
        if binding is not None and binding.interface != event.interface:
            return {"status": "MIRROR_COPY"}

        try:
            assignments = self.leases.assignments(now)
        except OSError:
            assignments = {}
        expected = (binding.network_ip or assignments.get(binding.mac)) if binding else None
        known_ips = {b.network_ip or assignments.get(b.mac) for b in self.inventory.values()}
        changed_mac = ingress is not None and event.mac is not None and event.mac != ingress.mac
        forged = changed_mac or (expected is not None and event.src != expected) or (
            event.mac is not None and binding is None and event.src in known_ips
        )
        if forged:
            threat, first = "suplantacion_ip_mac", event.second
        elif event.sid in self.signatures:
            threat, first = self.signatures[event.sid], event.second
        elif binding is not None:
            window_key = (binding.mac, event.protocol)
            window = self.windows.get(window_key)
            if window is None:
                window = self.windows[window_key] = ScanWindow(self.window, self.ports, self.hosts)
            detection = window.feed(event)
            if detection is None:
                if self.fan_in is not None and event.sid == OBSERVATION_SID:
                    return self._fan_in(event, binding, assignments, now)
                return {"status": "OBSERVATION_ONLY"}
            threat, first = detection
        else:
            return {"status": "UNREGISTERED_SOURCE"}

        key = [threat, event.src, event.dst, event.mac, event.second, event.port, event.protocol]
        digest = hashlib.sha256(json.dumps(key).encode()).hexdigest()[:24]
        result = {
            "version_esquema": 1, "id_incidente": "r3-" + digest, "id_decision": "r3-" + digest + "-1",
            "amenaza": threat, "src_ip": event.src, "src_mac": event.mac, "dst_ip": event.dst,
            "switch": None, "puerto": None, "t_primer_evento": utc(first), "t_alerta": utc(event.second),
            "t_decision": utc(max(now, event.second)), "t_regla_verificada": None, "accion": "sin_bloqueo",
            "motivo": "identidad_no_verificada", "nombre_regla": None, "vence_en": None,
        }
        cached = self.journal.get(result["id_decision"])
        if cached is not None:
            return cached
        observe = ("firma_en_observacion"
                   if event.sid == ICMP_OBSERVATION_SID or event.sid in self.alert_only_sids else None)
        return self._decide(result, binding, expected, ingress, event.src, event.mac, event.protocol, now, observe)

    def _decide(self, result, binding, expected, ingress, source, mac, protocol, now, observe):
        """Verifica identidad, confianza y modo; después mitiga o solo registra."""
        if {source, expected} & self.trusted:
            result["motivo"] = "origen_de_confianza"
        elif binding is not None and expected is not None and mac is not None:
            try:
                # El espejo de ingreso se enlaza a un puerto físico de OVS.
                valid = ingress is not None or verified_port(self.request, binding, now, self.device_age)
            except (OSError, RuntimeError, ValueError, TypeError):
                valid = False
                result["motivo"] = "controlador_no_verificado"
            if valid:
                result.update(switch=binding.switch, puerto=binding.port)
                if observe is not None:
                    result["motivo"] = observe
                elif self.mode == "monitor":
                    result["motivo"] = "modo_monitor"
                elif protocol is None:
                    result["motivo"] = "protocolo_no_verificado"
                else:
                    return self._mitigate(result, binding, now, protocol)
        self.journal.reserve(result, now)
        self.journal.emit(result)
        return result

    def _scope(self, binding):
        return f"{binding.switch}/{binding.port}/{binding.mac}"

    def _fan_in(self, event, binding, assignments, now):
        """Ataque coordinado: un incidente y una decisión por participante."""
        if self.journal.active(self._scope(binding)):
            # Un origen ya contenido no vuelve a contar hasta que vence su regla.
            return {"status": "OBSERVATION_ONLY"}
        hit = self.fan_in.feed(event, binding.mac)
        if hit is None:
            return {"status": "OBSERVATION_ONLY"}
        participants, first, open_incident = hit
        if open_incident is None:
            key = [FAN_IN_THREAT, event.dst, event.port, event.protocol, first, [mac for mac, _ in participants]]
            incident, offset = "r3-" + hashlib.sha256(json.dumps(key).encode()).hexdigest()[:24], 0
            self.fan_in.opened(event, incident, first, len(participants))
        else:
            # Incorporación tardía: el origen alcanzó el umbral mientras el incidente seguía abierto.
            incident, offset = open_incident["id"], open_incident["miembros"]
            open_incident["miembros"] += len(participants)
        results = []
        for number, (mac, source) in enumerate(participants, start=offset + 1):
            member = self.inventory[mac]
            expected = member.network_ip or assignments.get(mac)
            result = {
                "version_esquema": 1, "id_incidente": incident, "id_decision": f"{incident}-{number}",
                "amenaza": FAN_IN_THREAT, "src_ip": source, "src_mac": mac, "dst_ip": event.dst,
                "switch": None, "puerto": None, "t_primer_evento": utc(first), "t_alerta": utc(event.second),
                "t_decision": utc(max(now, event.second)), "t_regla_verificada": None, "accion": "sin_bloqueo",
                "motivo": "identidad_no_verificada", "nombre_regla": None, "vence_en": None,
            }
            cached = self.journal.get(result["id_decision"])
            if cached is not None:
                results.append(cached)
                continue
            ingress = member if member.ingress_mirror else None
            observe = "correlacion_en_observacion" if self.fan_in_alert_only else None
            results.append(self._decide(result, member, expected, ingress, source, mac, event.protocol,
                                        now, observe))
        return {**results[0], "participantes": len(results)}

    def _mitigate(self, result, binding, now, protocol):
        scope = self._scope(binding)
        if self.journal.active(scope):
            result["motivo"] = "mitigacion_activa"
            self.journal.reserve(result, now)
            self.journal.emit(result)
            return result
        count = self.journal.previous_blocks(scope, now - 600)
        ttl = self.durations[min(count, len(self.durations) - 1)]
        target = str(DATA) if result["amenaza"] == "barrido_hosts" else result["dst_ip"] + "/32"
        # Un incidente coordinado tiene varias reglas: desde la segunda, el nombre sale de la decisión.
        name = ("g2-" + result["id_incidente"] if result["id_decision"].endswith("-1")
                else "g2-r3-" + hashlib.sha256(result["id_decision"].encode()).hexdigest()[:24])
        rule = {
            "switch": binding.switch, "name": name,
            "table": "0", "priority": str(self.priority), "active": "true", "idle_timeout": "0",
            "hard_timeout": str(ttl), "in_port": str(binding.port), "eth_type": "0x0800",
            "eth_src": result["src_mac"], "ip_proto": protocol,
            "ipv4_src": result["src_ip"] + "/32", "ipv4_dst": target, "actions": "",
        }
        result.update(accion="error_mitigacion", motivo="instalacion_sin_confirmar", nombre_regla=rule["name"])
        self.journal.reserve(result, now, scope, rule)
        switch = self.backends[binding.switch]
        try:
            switch.install(rule)
            installed = max(self.clock(), now)
            confirmed = switch.observe(rule["name"]) == rule
        except (RuntimeError, OSError, ValueError):
            confirmed = False
        if confirmed:
            verified = max(self.clock(), timestamp(result["t_decision"]).timestamp())
            result.update(accion="bloqueo_verificado", motivo="regla_confirmada",
                          t_regla_verificada=utc(verified), vence_en=utc(max(installed + ttl, verified)))
        self.journal.emit(result)
        return result

    def cleanup(self):
        now = self.clock()
        if self.mode != "enforce" or now < self.next_cleanup:
            return
        self.next_cleanup = now + 5
        rows = self.journal.db.execute(
            "SELECT id,rule FROM decisions WHERE rule IS NOT NULL AND retired=0 AND cleanup_at<=? LIMIT 10",
            (now,),
        ).fetchall()
        for decision_id, text in rows:
            rule = json.loads(text)
            backend = self.backends[rule["switch"]]
            try:
                backend.track(rule)
                backend.remove(rule["name"])
            except (RuntimeError, OSError, ValueError):
                continue
            self.journal.db.execute("UPDATE decisions SET retired=1 WHERE id=?", (decision_id,))
