"""Prueba de capacidad de R3 en el VNRT: carga legítima concurrente desde h1-h3 y un
escaneo real desde h4 en mitad de la carga. Mide conexiones/s, alertas/s del IDS,
retraso del colector (bytes de EVE pendientes), CPU/RAM de P03 y si el ataque se
sigue detectando y bloqueando bajo carga.

Uso: python capacidad_r3.py <carpeta_salida> [solicitudes_por_host] [concurrencia]
"""
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

from campana_r3 import AGENTE, GW, IP, RECURSOS, SONDEO_SW, SSH, desfase, fondo, iso, ssh

PENDIENTE = r'''
import json, os, sys, time
fin = time.time() + float(sys.argv[1])
while time.time() < fin:
    t = time.time()
    try:
        size = os.stat("/var/log/suricata-p03/eve.json").st_size
        cur = json.load(open("/var/lib/sdn-p03/collector/cursor.json"))["offset"]
        print(json.dumps({"t": t, "pendiente_bytes": size - cur}), flush=True)
    except Exception as e:
        print(json.dumps({"t": t, "error": type(e).__name__}), flush=True)
    time.sleep(0.5)
'''

CONTEO = r'''
import json, sys
from datetime import datetime
a, b = float(sys.argv[1]), float(sys.argv[2])
alertas, por_seg, otros = 0, {}, {}
with open("/var/log/suricata-p03/eve.json", "rb") as f:
    f.seek(max(0, __import__("os").path.getsize("/var/log/suricata-p03/eve.json") - 60_000_000))
    for line in f:
        try: e = json.loads(line)
        except ValueError: continue
        tt = datetime.fromisoformat(e["timestamp"].replace("+0000", "+00:00")).timestamp()
        if not a <= tt <= b: continue
        if e.get("event_type") == "alert":
            sid = e["alert"]["signature_id"]
            if sid == 1103001:
                alertas += 1; s = int(tt); por_seg[s] = por_seg.get(s, 0) + 1
            else:
                otros[sid] = otros.get(sid, 0) + 1
lotes, errores, eventos = 0, 0, 0
for line in open("/var/lib/sdn-p03/collector/deliveries.jsonl"):
    try: d = json.loads(line)
    except ValueError: continue
    if d.get("operation") != "r3_batch": continue
    tt = datetime.fromisoformat(d["at"]).timestamp()
    if not a <= tt <= b + 30: continue
    if "error" in d or d.get("http_status") != 200: errores += 1; continue
    lotes += 1
    try: eventos += len(json.loads(d["response"]).get("results", []))
    except Exception: pass
print(json.dumps({"alertas_1103001": alertas, "max_alertas_por_s": max(por_seg.values(), default=0),
                  "otras_firmas": otros, "lotes_r3_entregados": lotes, "lotes_con_error": errores,
                  "eventos_en_respuestas": eventos}))
'''


def main():
    salida = Path(sys.argv[1]); salida.mkdir(parents=True, exist_ok=True)
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 600
    conc = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    total = 150
    offsets = {h: round(desfase(h), 3) for h in ("h1", "h2", "h3", "h4")}
    inc_f = (salida / "incidentes_crudos.jsonl").open("w", encoding="utf-8")
    inc = subprocess.Popen(SSH + ["-p", "5810", f"ubuntu@{GW}",
                                  f"timeout {total} tail -n0 -F /var/lib/sdn-p03/receiver/r3/incidentes.jsonl"],
                           stdout=inc_f, stderr=subprocess.DEVNULL, text=True)
    procesos = [(inc, inc_f),
                fondo("ctl", SONDEO_SW, str(total), salida / "reglas_sw2_sw3.jsonl"),
                fondo("app", RECURSOS, f"{total} sdn-p03-events", salida / "recursos_app.jsonl"),
                fondo("ids", RECURSOS, f"{total} sdn-p03-ids,sdn-p03-collector", salida / "recursos_ids.jsonl"),
                fondo("ids", PENDIENTE, str(total), salida / "pendiente_colector.jsonl")]
    t0 = time.time()
    time.sleep(20)                                   # reposo de referencia
    resultados = {}

    def cargar(h):
        out, err = ssh(h, f"python3 - portal {n} 0 {conc}", entrada=AGENTE, timeout=400)
        resultados[h] = json.loads(out.strip().splitlines()[-1]) if out.strip() else {"error": err[-300:]}

    hilos = [threading.Thread(target=cargar, args=(h,)) for h in ("h1", "h2", "h3")]
    t_carga = time.time()
    for h in hilos:
        h.start()
    time.sleep(15)
    out, _ = ssh("h4", f"python3 - escaneo {IP['h2']} 9600 40", entrada=AGENTE)
    ataque = json.loads(out.strip().splitlines()[-1])
    ataque["t_inicio_local"] = ataque["t_inicio"] - offsets["h4"]
    for h in hilos:
        h.join()
    t_fin_carga = time.time()
    time.sleep(max(0, t0 + total - 5 - time.time()))
    for p, f in procesos:
        p.terminate()
        try: p.wait(10)
        except subprocess.TimeoutExpired: p.kill()
        f.close()
    conteo, _ = ssh("ids", f"python3 - {t_carga} {t_fin_carga}", entrada=CONTEO, timeout=120)
    resumen = {"t_inicio_reposo": iso(t0), "t_inicio_carga": iso(t_carga), "t_fin_carga": iso(t_fin_carga),
               "solicitudes_por_host": n, "concurrencia_por_host": conc, "carga": resultados,
               "ataque_bajo_carga": ataque, "desfases": offsets, "ids": json.loads(conteo or "{}")}
    (salida / "capacidad_detalle.json").write_text(json.dumps(resumen, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(resumen, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
