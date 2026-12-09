"""Carga de ensayo conocida desde h1 (usuario ubuntu, sin sudo).

Pide la página del portal (https://192.168.10.10/) N veces con varios hilos y registra los
contadores de la tarjeta de datos de h1 (ens4) antes y después. Esos contadores son la
referencia para comprobar lo que mide el switch en el puerto de h1 (sw2 p3).

  python3 carga_h1.py --peticiones 1500 --hilos 4 --out carga.json
  python3 carga_h1.py --duracion 3 --hilos 4 --out rafaga.json       # ráfaga corta
  python3 carga_h1.py --duracion 60 --hilos 4 --out sostenida.json   # carga sostenida

Con --duracion, los hilos piden la página sin pausa hasta que se cumple el tiempo (no se usa
--peticiones).
"""
from __future__ import annotations

import argparse
import json
import ssl
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

URL = "https://192.168.10.10/"
NIC = "ens4"


def nic(name: str = NIC) -> dict:
    base = Path(f"/sys/class/net/{name}/statistics")
    return {k: int((base / k).read_text()) for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--peticiones", type=int, default=1500)
    ap.add_argument("--duracion", type=float, help="segundos de carga en lugar de un número de peticiones")
    ap.add_argument("--hilos", type=int, default=4)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # certificado propio del portal
    lock, stats = threading.Lock(), {"ok": 0, "error": 0, "bytes_cuerpo": 0}
    pending = iter(range(a.peticiones))
    deadline = {"t": None}

    def keep_going() -> bool:
        if deadline["t"] is not None:
            return time.time() < deadline["t"]
        return next(pending, None) is not None

    def worker():
        while True:
            with lock:
                if not keep_going():
                    return
            try:
                with urllib.request.urlopen(URL, context=ctx, timeout=10) as resp:
                    size = len(resp.read())
                with lock:
                    stats["ok"] += 1
                    stats["bytes_cuerpo"] += size
            except OSError:
                with lock:
                    stats["error"] += 1

    n0, t0 = nic(), time.time()
    start = datetime.now(timezone.utc).isoformat()
    if a.duracion is not None:
        deadline["t"] = t0 + a.duracion
    threads = [threading.Thread(target=worker) for _ in range(a.hilos)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    n1, t1 = nic(), time.time()
    out = {"inicio": start, "fin": datetime.now(timezone.utc).isoformat(), "segundos": round(t1 - t0, 3),
           "modo": "duracion" if a.duracion is not None else "peticiones", "duracion_s": a.duracion,
           "peticiones": stats["ok"] + stats["error"] if a.duracion is not None else a.peticiones,
           **stats, "nic": NIC,
           "nic_delta": {k: n1[k] - n0[k] for k in n0}}
    Path(a.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
