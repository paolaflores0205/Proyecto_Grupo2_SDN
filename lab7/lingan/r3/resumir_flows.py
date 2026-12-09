"""Resume flujos EVE de una ventana ya clasificada como tráfico legítimo."""

import argparse
from collections import Counter, defaultdict, deque
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path


def instante(texto):
    fecha = datetime.fromisoformat(texto)
    if fecha.utcoffset() is None:
        raise ValueError(f"falta la zona horaria en {texto}")
    return fecha


def origen(texto):
    nombre, separador, ip = texto.partition("=")
    if not nombre or not separador:
        raise ValueError("el origen debe tener formato nombre=IPv4")
    return nombre, IPv4Address(ip)


def maximo_distinto(eventos, ventana_s):
    """eventos contiene pares (instante, valor) en el intervalo analizado."""
    activos = deque()
    ocurrencias = Counter()
    maximo = 0
    for tiempo, valor in sorted(eventos):
        while activos and tiempo - activos[0][0] >= ventana_s:
            _, anterior = activos.popleft()
            ocurrencias[anterior] -= 1
            if ocurrencias[anterior] == 0:
                del ocurrencias[anterior]
        activos.append((tiempo, valor))
        ocurrencias[valor] += 1
        maximo = max(maximo, len(ocurrencias))
    return maximo


def resumir(lineas, origenes, red_destino, desde, hasta, ventana_s):
    flujos = defaultdict(list)
    for numero, linea in enumerate(lineas, start=1):
        if not linea.strip():
            continue
        try:
            evento = json.loads(linea)
            if evento["event_type"] != "flow":
                continue
            ip = evento["src_ip"]
            if ip not in origenes:
                continue
            destino = IPv4Address(evento["dest_ip"])
            inicio = instante(evento["flow"]["start"])
            if destino in red_destino and desde <= inicio < hasta:
                flujos[ip].append((inicio.timestamp(), str(destino), evento.get("dest_port")))
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"línea EVE {numero}: {error}") from error

    hosts = {}
    for ip, nombre in origenes.items():
        observados = flujos[ip]
        if not observados:
            hosts[nombre] = {"ip": ip, "registros_flow": 0, "maximos": None}
            continue
        puertos = []
        puertos_por_destino = defaultdict(list)
        for tiempo, destino, puerto in observados:
            if type(puerto) is int and 1 <= puerto <= 65535:
                puertos.append((tiempo, puerto))
                puertos_por_destino[destino].append((tiempo, puerto))
        hosts[nombre] = {
            "ip": ip,
            "registros_flow": len(observados),
            "maximos": {
                "destinos_distintos": maximo_distinto(
                    [(tiempo, destino) for tiempo, destino, _ in observados], ventana_s
                ),
                "puertos_distintos": maximo_distinto(puertos, ventana_s) if puertos else None,
                "puertos_distintos_en_un_destino": max(
                    (maximo_distinto(grupo, ventana_s) for grupo in puertos_por_destino.values()),
                    default=None,
                ),
            },
        }
    return hosts


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("eve", type=Path, help="archivo EVE en JSONL")
    args.add_argument("--origen", type=origen, action="append", required=True)
    args.add_argument("--red-destino", type=IPv4Network, required=True)
    args.add_argument("--desde", type=instante, required=True)
    args.add_argument("--hasta", type=instante, required=True)
    args.add_argument("--ventana-s", type=int, default=10)
    opciones = args.parse_args()
    if opciones.hasta <= opciones.desde or opciones.ventana_s < 1:
        args.error("el intervalo y la ventana deben ser positivos")
    origenes = {str(ip): nombre for nombre, ip in opciones.origen}
    if len(origenes) != len(opciones.origen) or len(set(origenes.values())) != len(origenes):
        args.error("cada IP y cada nombre de origen debe ser único")
    try:
        with opciones.eve.open(encoding="utf-8") as entrada:
            hosts = resumir(
                entrada, origenes, opciones.red_destino, opciones.desde, opciones.hasta,
                opciones.ventana_s,
            )
    except (OSError, ValueError) as error:
        args.error(str(error))
    print(json.dumps({
        "archivo_eve": opciones.eve.name,
        "inicio": opciones.desde.isoformat(),
        "fin": opciones.hasta.isoformat(),
        "red_destino": str(opciones.red_destino),
        "ventana_s": opciones.ventana_s,
        "hosts": hosts,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
