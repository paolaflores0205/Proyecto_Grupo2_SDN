#!/usr/bin/env python3
"""Demo R3 "todos a uno": un bot manda 80 solicitudes HTTPS al portal en 10 s
(8 por segundo). Dura 10 s para que el bloqueo se note aunque R3 tarde un par de segundos.
Se corre a la vez en h2 y h3. Para que coincidan sin coordinar el Enter, ambos esperan
al siguiente segundo multiplo de 20 del reloj (NTP), con al menos 5 s de margen.
Uso: python3 bots.py [IP_destino]"""
import concurrent.futures as cf, socket, ssl, sys, time
N, PASO = 80, 0.125  # 80 solicitudes, una cada 0,125 s = 10 s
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
print(time.strftime("%H:%M:%S"), f"{N} solicitudes a", ip, f"en {N * PASO:g} s ...", flush=True)
with cf.ThreadPoolExecutor(16) as ex:
    futs = []
    for i in range(N):
        time.sleep(max(0, inicio + i * PASO - time.time()))
        futs.append(ex.submit(pedir, i))
    r = [f.result() for f in futs]
print(time.strftime("%H:%M:%S"), f"respondidas {sum(r)}/{N} (las que fallan son las bloqueadas por R3)", flush=True)
