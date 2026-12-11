"""Asignaciones de acceso y reglas temporales de R3 para el Grupo 2."""

import csv
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import re

from floodlight import FloodlightSwitch, IntegrationError, number


DATA = IPv4Network("192.168.10.0/24")
EDGES = {
    "00:00:00:00:00:00:00:02": ("t5rx31", {3, 4, 5}),
    "00:00:00:00:00:00:00:03": ("t5rx32", {3, 4}),
}
PROTECTED = frozenset({"192.168.10.10", "192.168.10.254"})
SW3 = "00:00:00:00:00:00:00:03"
PORT_MIRRORS = {(SW3, 3): "r3rx323", (SW3, 4): "r3rx324"}


def mac_address(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise ValueError("MAC de origen inválida")
    return value.lower()


@dataclass(frozen=True)
class Access:
    mac: str
    switch: str
    port: int
    network_ip: str | None = None
    ingress_mirror: str | None = None

    @property
    def interface(self):
        return self.ingress_mirror or EDGES[self.switch][0]


def read_inventory(rows):
    inventory = {}
    occupied = set()
    static_ips = set()
    for row in rows:
        mac = mac_address(row["mac"])
        switch, port = row["switch"], row["port"]
        if switch not in EDGES or type(port) is not int or port not in EDGES[switch][1]:
            raise ValueError("Asignación fuera de los puertos de acceso de R3")
        if mac in inventory or (switch, port) in occupied:
            raise ValueError("MAC o puerto repetido en el inventario de R3")
        ip = row.get("static_ip")
        if ip is not None:
            ip = str(IPv4Address(ip))
            if IPv4Address(ip) not in DATA or ip in PROTECTED or ip in static_ips:
                raise ValueError("IP estática fuera del alcance del inventario")
            static_ips.add(ip)
        occupied.add((switch, port))
        mirror = row.get("ingress_mirror")
        if mirror is not None and (mirror != PORT_MIRRORS.get((switch, port)) or ip is None):
            raise ValueError("Espejo de ingreso fuera de la asignación estática de R3")
        inventory[mac] = Access(mac, switch, port, ip, mirror)
    if not inventory:
        raise ValueError("Hace falta al menos una asignación de acceso")
    return inventory


class KeaLeases:
    """Lee el memfile IPv4 de Kea. La última entrada por dirección prevalece."""

    def __init__(self, path):
        self.path = Path(path)
        self.checked_at = float("-inf")
        self.leases = {}

    def assignments(self, now):
        if now - self.checked_at >= 2:
            rows = {}
            for path in (Path(str(self.path) + ".2"), Path(str(self.path) + ".1"), self.path):
                try:
                    with path.open(encoding="utf-8", newline="") as stream:
                        for row in csv.DictReader(stream):
                            address = row.get("address")
                            if address:
                                rows[address] = row
                except FileNotFoundError:
                    if path == self.path:
                        raise
            leases = {}
            for ip, row in rows.items():
                try:
                    if (IPv4Address(ip) in DATA and ip not in PROTECTED and row["state"] == "0"
                            and int(row["valid_lifetime"]) > 0 and int(row["expire"]) > now):
                        leases.setdefault(mac_address(row["hwaddr"]), []).append((ip, int(row["expire"])))
                except (ValueError, TypeError, KeyError):
                    continue
            self.leases, self.checked_at = leases, now
        return {
            mac: ips[0] for mac, rows in self.leases.items()
            if len(ips := [ip for ip, expires in rows if expires > now]) == 1
        }


def verified_port(request, binding, now, max_age=300):
    """Exige una ubicación única y reciente (hasta max_age s) según el Device Manager."""
    devices = request("/wm/device/")
    if isinstance(devices, dict):
        devices = devices.get("devices")
    if not isinstance(devices, list):
        raise IntegrationError("Respuesta de ubicaciones inválida")
    found = []
    for device in devices:
        if binding.mac not in [str(mac).lower() for mac in device.get("mac", ())]:
            continue
        found.append(device)
    if len(found) != 1:
        return False
    device = found[0]
    points = device.get("attachmentPoint", ())
    if len(points) != 1:
        return False
    point = points[0]
    return (
        -5 <= now - number(device.get("lastSeen", 0)) / 1000 <= max_age
        and point.get("errorStatus") is None
        and point.get("switchDPID", "").lower() == binding.switch
        and number(point.get("port")) == binding.port
    )


class AccessSwitch(FloodlightSwitch):
    """Conserva la verificación de Floodlight, con el alcance propio de R3."""

    def track(self, rule):
        keys = {
            "switch", "name", "table", "priority", "active", "idle_timeout", "hard_timeout",
            "in_port", "eth_type", "eth_src", "ip_proto", "ipv4_src", "ipv4_dst", "actions",
        }
        try:
            source = IPv4Network(rule["ipv4_src"])
            target = IPv4Network(rule["ipv4_dst"])
            if (
                set(rule) != keys or self.dpid not in EDGES or rule["switch"] != self.dpid
                or not re.fullmatch(r"g2-r3-[0-9a-f]{24}", rule["name"])
                or rule["table"] != "0" or rule["active"] != "true" or rule["actions"] != ""
                or rule["eth_type"] != "0x0800" or rule["idle_timeout"] != "0"
                or rule["ip_proto"] not in ("1", "6", "17")
                or mac_address(rule["eth_src"]) != rule["eth_src"]
                or source.prefixlen != 32 or not source.subnet_of(DATA)
                or str(source.network_address) in PROTECTED
                or not target.subnet_of(DATA) or target.prefixlen not in (24, 32)
                or int(rule["in_port"]) not in EDGES[self.dpid][1]
                or not 1 <= int(rule["hard_timeout"]) <= 300
                or not 1 <= int(rule["priority"]) <= 65535
            ):
                raise ValueError()
        except (KeyError, ValueError, TypeError):
            raise IntegrationError("Regla fuera del alcance de R3") from None
        self.expected[rule["name"]] = dict(rule)
