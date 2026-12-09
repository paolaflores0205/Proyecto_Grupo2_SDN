"""Reproduce en la VM app, sin tocar el portal, la retención de gunicorn por conexiones TLS mudas.

Levanta /usr/bin/gunicorn (la misma versión del portal) en 127.0.0.1 con una app mínima y un
certificado temporal. Abre N conexiones TCP que no envían el ClientHello (como las de un bot
cuyo tráfico empieza a descartarse a mitad de la conexión) y mide a un cliente normal cada 0,5 s.
Uso (en app, usuario sin privilegios): python3 prueba_gunicorn.py
"""
import json, os, socket, ssl, subprocess, sys, tempfile, time

APP = "def app(environ, start_response):\n    start_response('200 OK', [('Content-Type', 'text/plain')])\n    return [b'ok']\n"
CASOS = [
    ("actual_w1_t2", ["--workers", "1", "--threads", "2"], 10),
    ("w4_t16", ["--workers", "4", "--threads", "16"], 10),
    ("w4_t16_40mudas", ["--workers", "4", "--threads", "16"], 40),
    ("w4_t32_40mudas", ["--workers", "4", "--threads", "32"], 40),
]
DUR, MUDAS_EN, PUERTO = 75, 3, 18443


def cliente(ctx):
    t = time.time()
    try:
        with socket.create_connection(("127.0.0.1", PUERTO), timeout=1.5) as s:
            with ctx.wrap_socket(s, server_hostname="localhost") as c:
                c.settimeout(1.5)
                c.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                ok = c.recv(64).startswith(b"HTTP/1.1 200")
    except Exception:
        ok = False
    return round(t, 2), ok


def caso(nombre, args, mudas, carpeta):
    srv = subprocess.Popen(["/usr/bin/gunicorn", *args, "--bind", f"127.0.0.1:{PUERTO}", "--certfile", f"{carpeta}/c.pem",
                            "--keyfile", f"{carpeta}/k.pem", "--timeout", "30", "--chdir", carpeta, "--log-level", "warning",
                            "app:app"], stdout=subprocess.DEVNULL, stderr=open(f"{carpeta}/{nombre}.log", "w"))
    time.sleep(2)
    ctx = ssl._create_unverified_context()
    t0, abiertas, filas = time.time(), [], []
    while time.time() - t0 < DUR:
        if not abiertas and time.time() - t0 >= MUDAS_EN:
            for _ in range(mudas):
                s = socket.create_connection(("127.0.0.1", PUERTO)); abiertas.append(s)   # nunca envían ClientHello
        filas.append(cliente(ctx))
        time.sleep(max(0, 0.5 - (time.time() - filas[-1][0])))
    for s in abiertas:
        s.close()
    srv.terminate(); srv.wait(10)
    caidas = [t - t0 for t, ok in filas if not ok]
    return {"caso": nombre, "args": args, "conexiones_mudas": mudas, "consultas": len(filas),
            "exitosas": sum(ok for _, ok in filas),
            "sin_respuesta_desde_s": round(min(caidas), 1) if caidas else None,
            "sin_respuesta_hasta_s": round(max(caidas), 1) if caidas else None,
            "segundos_sin_servicio": round(0.5 * len(caidas), 1)}


def main():
    with tempfile.TemporaryDirectory(prefix="prueba-gunicorn-") as carpeta:
        open(f"{carpeta}/app.py", "w").write(APP)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                        "-keyout", f"{carpeta}/k.pem", "-out", f"{carpeta}/c.pem"], check=True, capture_output=True)
        for nombre, args, mudas in CASOS:
            r = caso(nombre, args, mudas, carpeta)
            print(json.dumps(r), flush=True)


if __name__ == "__main__":
    main()
