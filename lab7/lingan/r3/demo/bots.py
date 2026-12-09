#!/usr/bin/env python3
"""Demo R3 "todos a uno": un bot manda 40 solicitudes HTTPS al portal en 5 s.
Se corre a la vez en h2 y h3. Para que coincidan sin coordinar el Enter, ambos esperan
al siguiente segundo multiplo de 20 del reloj (NTP), con al menos 5 s de margen.
Uso: python3 bots.py [IP_destino]"""
import concurrent.futures as cf, socket, ssl, sys, time
ip = sys.argv[1] if len(sys.argv) > 1 else "192.168.10.10"
ctx = ssl._create_unverified_context()
def pedir(_):
    try:
        s = socket.create_connection((ip, 443), timeout=3)
        c = ctx.wrap_socket(s, server_hostname=ip); c.settimeout(3)
        c.sendall(b"GET / HTTP/1.1\r\nHost: portal\r\nConnection: close\r\n\r\n")
        ok = c.recv(12).startswith(b"HTTP/1.1 200"); c.close(); return ok
    except Exception:
        return False
inicio = (int(time.time()) // 20 + 1) * 20
if inicio - time.time() < 5:
    inicio += 20
print(time.strftime("%H:%M:%S"), socket.gethostname(), "atacara a las", time.strftime("%H:%M:%S", time.localtime(inicio)), flush=True)
time.sleep(inicio - time.time())
print(time.strftime("%H:%M:%S"), "40 solicitudes a", ip, "en 5 s ...", flush=True)
with cf.ThreadPoolExecutor(16) as ex:
    futs = []
    for i in range(40):
        time.sleep(max(0, inicio + i * 0.125 - time.time()))
        futs.append(ex.submit(pedir, i))
    r = [f.result() for f in futs]
print(time.strftime("%H:%M:%S"), f"respondidas {sum(r)}/40 (las que fallan son las bloqueadas por R3)", flush=True)
