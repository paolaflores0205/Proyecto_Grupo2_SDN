"""Habilita dos copias GRE de ingreso para R3 conservando el espejo general."""

import argparse
from dataclasses import dataclass
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import socket
import subprocess


BRIDGE = "br-sdn"
SW3_IP = "10.254.32.1"
IDS_IP = "10.254.32.2"
YAML = Path("/etc/sdn-p03/suricata.yaml")
RUNNER = Path("/opt/sdn-p03/preparar_ingreso_sw3.py")
DROPIN = Path("/etc/systemd/system/sdn-p03-ids.service.d/40-r3-sw3-ingress.conf")


@dataclass(frozen=True)
class Mirror:
    port: str
    ofport: int
    key: int
    cluster: int

    @property
    def output(self):
        return f"r3tx{self.key}"

    @property
    def receiver(self):
        return f"r3rx{self.key}"

    @property
    def name(self):
        return f"g2-r3-h{self.ofport + 1}-ingreso"


MIRRORS = (Mirror("ens6", 3, 323, 136), Mirror("ens7", 4, 324, 137))


def run(*command, check=True):
    return subprocess.run(command, check=check, timeout=20, capture_output=True, text=True)


def tables(lines):
    result = []
    for line in lines.splitlines():
        raw = json.loads(line)
        result.append([dict(zip(raw["headings"], data)) for data in raw["data"]])
    return result


def references(raw):
    kind, value = raw
    return {value} if kind == "uuid" else {entry[1] for entry in value}


def switch_tables():
    lines = run(
        "ovs-vsctl", "--timeout=6", "--format=json",
        "--columns=_uuid,name,select_all,select_src_port,select_dst_port,output_port", "list", "Mirror",
        "--", "--columns=_uuid,name", "list", "Port",
        "--", "--columns=name,ofport,type,options", "list", "Interface",
    ).stdout
    return tables(lines)


def check_existing(mirrors, ports):
    port_ids = {row["name"]: row["_uuid"][1] for row in ports}
    general = [m for m in mirrors if m["name"] == "lab6-sw3-ids"]
    if (len(general) != 1 or general[0]["select_all"] is not True
            or references(general[0]["output_port"]) != {port_ids.get("t5tx32")}
            or any(m.port not in port_ids for m in MIRRORS)):
        raise ValueError("El espejo general o los puertos de acceso no coinciden con la captura")
    return port_ids


def check_mirrors(state):
    mirrors, ports, interfaces = state
    port_ids = check_existing(mirrors, ports)
    by_name = {r["name"]: r for r in interfaces}
    configured = []
    for m in MIRRORS:
        if by_name.get(m.port, {}).get("ofport") != m.ofport:
            raise ValueError(f"Puerto OpenFlow distinto al previsto para {m.port}")
        matches = [r for r in mirrors if r["name"] == m.name]
        if not matches and m.output not in port_ids:
            continue
        if len(matches) != 1:
            raise ValueError(f"Configuración parcial de {m.name}")
        found = matches[0]
        port = by_name.get(m.output, {})
        gre = dict(port.get("options", ["map", []])[1])
        endpoints = {"local_ip": SW3_IP, "remote_ip": IDS_IP, "key": str(m.key)}
        if (found["select_all"] or references(found["select_src_port"]) != {port_ids[m.port]}
                or references(found["select_dst_port"])
                or references(found["output_port"]) != {port_ids.get(m.output)}
                or port.get("type") != "gre"
                or any(gre.get(key) != value for key, value in endpoints.items())):
            raise ValueError(f"Configuración distinta a la prevista en {m.name}")
        configured.append(m)
    return configured


def ovs_transaction():
    args = ["ovs-vsctl", "--timeout=10"]
    for index, m in enumerate(MIRRORS, start=1):
        args += ["--", "add-port", BRIDGE, m.output,
                 "--", "set", "Interface", m.output, "type=gre", f"options:local_ip={SW3_IP}",
                 f"options:remote_ip={IDS_IP}", f"options:key={m.key}", "options:df_default=false",
                 "--", f"--id=@src{index}", "get", "Port", m.port,
                 "--", f"--id=@out{index}", "get", "Port", m.output,
                 "--", f"--id=@mirror{index}", "create", "Mirror", f"name={m.name}",
                 f"select_src_port=@src{index}", f"output_port=@out{index}",
                 "--", "add", "Bridge", BRIDGE, "mirrors", f"@mirror{index}"]
    return args


def switch_setup(apply):
    route = run("ip", "route", "get", IDS_IP).stdout
    if f"dev ens8 src {SW3_IP}" not in route:
        raise ValueError("El transporte hacia el IDS no usa la interfaz dedicada de sw3")
    if not apply:
        snapshot = Path.home() / "r3-sw3-espejos-20261205.jsonl"
        check_existing(*tables(snapshot.read_text()))
        print("Captura de OVS y ruta de sw3 verificadas.")
        return
    state = switch_tables()
    before = check_mirrors(state)
    if not before:
        run(*ovs_transaction())
        try:
            if len(check_mirrors(switch_tables())) != len(MIRRORS):
                raise RuntimeError("La configuración aplicada no se pudo verificar")
        except (ValueError, RuntimeError, subprocess.SubprocessError):
            mirrors, ports, _ = switch_tables()
            ids = check_existing(mirrors, ports)
            commands = ["ovs-vsctl", "--timeout=10"]
            for m in MIRRORS:
                owned = [r for r in mirrors if r["name"] == m.name
                         and references(r["select_src_port"]) == {ids[m.port]}
                         and references(r["output_port"]) == {ids.get(m.output)}]
                if len(owned) == 1:
                    identifier = owned[0]["_uuid"][1]
                    commands += ["--", "remove", "Bridge", BRIDGE, "mirrors", identifier,
                                 "--", "destroy", "Mirror", identifier,
                                 "--", "--if-exists", "del-port", BRIDGE, m.output]
            if len(commands) > 2:
                run(*commands)
            raise
    elif len(before) != len(MIRRORS):
        raise ValueError("Se requiere revisar los espejos parciales antes de reintentar")
    print("Sw3 conserva el espejo general y añade los dos espejos de ingreso.")


def receiver_link(mirror):
    status = run("ip", "-d", "-j", "link", "show", "dev", mirror.receiver, check=False)
    if status.returncode:
        return None
    link = json.loads(status.stdout)[0]
    info = link.get("linkinfo", {})
    data = info.get("info_data", {})
    if (info.get("info_kind") != "gretap" or data.get("local") != IDS_IP or data.get("remote") != SW3_IP
            or any(int(IPv4Address(data.get(key, "0.0.0.0"))) != mirror.key for key in ("ikey", "okey"))):
        raise ValueError(f"La interfaz {mirror.receiver} existe con otros parámetros")
    return link


def setup_receivers():
    for m in MIRRORS:
        if receiver_link(m) is None:
            run("ip", "link", "add", m.receiver, "type", "gretap",
                "local", IDS_IP, "remote", SW3_IP, "key", str(m.key))
        Path(f"/proc/sys/net/ipv6/conf/{m.receiver}/disable_ipv6").write_text("1\n")
        run("ip", "link", "set", m.receiver, "up")
        receiver_link(m)


def sensor_setup(apply):
    from preparar_monitor_r3 import Change, apply as install, validate_suricata

    route = run("ip", "route", "get", SW3_IP).stdout
    if f"dev ens5 src {IDS_IP}" not in route:
        raise ValueError("El IDS no tiene la ruta prevista hacia sw3")
    initial_links = {m.receiver: receiver_link(m) is not None for m in MIRRORS}
    yaml = YAML.read_text(encoding="utf-8")
    section = re.search(r"(?m)^af-packet:\n(?:[ \t].*\n|-[ \t].*\n)*", yaml)
    if not section or "- interface: t5rx32\n" not in section[0] or "    ethernet: yes\n" not in yaml:
        raise ValueError("El IDS debe tener el espejo general y los metadatos Ethernet de P03")
    content = section[0]
    for m in MIRRORS:
        addition = (f"- interface: {m.receiver}\n  threads: 1\n  cluster-id: {m.cluster}\n"
                    "  cluster-type: cluster_flow\n  defrag: true\n  use-mmap: true\n")
        if addition in content:
            continue
        if f"interface: {m.receiver}" in yaml or re.search(rf"(?m)^\s*cluster-id:\s*{m.cluster}\s*$", yaml):
            raise ValueError("La interfaz o el identificador de captura ya está asignado")
        content += addition
    updated = (yaml[:section.start()] + content + yaml[section.end():]).encode()
    validate_suricata(updated, Path("/etc/sdn-p03/marker.rules").read_bytes())
    if not apply:
        print("Enlace del IDS y configuración candidata de Suricata verificados.")
        return

    DROPIN.parent.mkdir(exist_ok=True)
    changes = [
        Change.read(RUNNER, Path(__file__).read_bytes()),
        Change.read(DROPIN, f"[Service]\nExecStartPre=/usr/bin/python3 {RUNNER} rx --apply\n".encode()),
        Change.read(YAML, updated),
    ]
    def verify_receivers():
        for m in MIRRORS:
            link = receiver_link(m)
            if link is None or "UP" not in link.get("flags", []):
                raise RuntimeError(f"No está activo el receptor {m.receiver}")

    try:
        install(changes, ("sdn-p03-ids.service",), reload_systemd=True, verify=verify_receivers)
    except BaseException:
        for m in MIRRORS:
            if not initial_links[m.receiver] and receiver_link(m) is not None:
                run("ip", "link", "del", m.receiver, check=False)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("sw3", "ids", "rx"))
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.apply and os.geteuid() != 0:
        parser.error("el cambio requiere una sesión de administrador")
    host = socket.gethostname().split(".")[0]
    if host != ("sw3" if args.role == "sw3" else "suricata"):
        parser.error(f"la VM {host} no corresponde a {args.role}")
    if args.role == "sw3":
        switch_setup(args.apply)
    elif args.role == "ids":
        sensor_setup(args.apply)
    elif args.apply:
        setup_receivers()
    else:
        parser.error("rx es el paso de arranque del servicio")


if __name__ == "__main__":
    main()
