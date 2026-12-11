#!/usr/bin/env python3
"""Demo R3: escaneo de 40 puertos TCP (conexiones normales, sin sudo).
Uso: python3 escaneo.py [IP_destino] [puerto_inicial]"""
import concurrent.futures as cf, socket, sys, time
ip = sys.argv[1] if len(sys.argv) > 1 else "192.168.10.10"
base = int(sys.argv[2]) if len(sys.argv) > 2 else 9000
def probar(p):
    s = socket.socket(); s.settimeout(1)
    try: return s.connect_ex((ip, p))
    finally: s.close()
print(time.strftime("%H:%M:%S"), f"escaneando {ip} puertos {base}-{base+39} ...")
with cf.ThreadPoolExecutor(40) as ex:
    r = list(ex.map(probar, range(base, base + 40)))
print(time.strftime("%H:%M:%S"), "40 puertos probados; abiertos:", [base + i for i, c in enumerate(r) if c == 0])
