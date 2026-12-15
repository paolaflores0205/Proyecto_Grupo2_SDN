#!/usr/bin/env python3
"""Demo R3 "barrido de equipos": un host toca un puerto en varios destinos de la
intranet dentro de la misma ventana de 10 s. R3 lo clasifica como barrido_hosts
cuando ve >= 4 destinos distintos desde el mismo origen (host_threshold).

A diferencia de escaneo.py (muchos puertos a UN destino -> escaneo_puertos), aqui
se toca UN puerto en MUCHOS destinos, para caer en la rama de barrido y no en la
de escaneo de puertos.

No necesita sudo: son conexiones TCP normales desde la interfaz de datos del host.
Uso: python3 barrido.py [puerto]"""
import concurrent.futures as cf
import socket
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 443
# Destinos de la intranet. Se toca uno por destino para que sea barrido y no escaneo.
TARGETS = [
    "192.168.10.10",   # portal
    "192.168.10.101",  # LMS (h5)
    "192.168.10.102",  # notas (h4)
    "192.168.10.1",    # h1
    "192.168.10.2",    # h2
    "192.168.10.3",    # h3
]


def own_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.168.10.10", 53))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def tocar(ip):
    s = socket.socket()
    s.settimeout(1)
    try:
        return s.connect_ex((ip, PORT))
    finally:
        s.close()


def main():
    mio = own_ip()
    destinos = [ip for ip in TARGETS if ip != mio]
    print(time.strftime("%H:%M:%S"), socket.gethostname(),
          f"barrido a {len(destinos)} equipos (puerto {PORT}) ...", flush=True)
    # Dos pasadas dentro de la ventana de 10 s para asegurar que R3 vea los destinos juntos.
    for _ in range(2):
        with cf.ThreadPoolExecutor(len(destinos)) as ex:
            list(ex.map(tocar, destinos))
        time.sleep(1)
    print(time.strftime("%H:%M:%S"),
          f"barrido completado sobre {len(destinos)} destinos distintos", flush=True)


if __name__ == "__main__":
    main()
