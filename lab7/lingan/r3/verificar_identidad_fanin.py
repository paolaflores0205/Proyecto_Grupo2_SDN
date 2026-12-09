"""Verifica en VNRT la corrección de identidad de A3 (device_max_age_s).

Espera a que algún host de sw2 lleve más de 300 s sin aparecer en el Device Manager de
Floodlight (el límite anterior) y entonces lanza C2 (bots h1 + h2 + h3 contra el portal).
Guarda la antigüedad de cada host justo antes y después. Solo SSH con llave, sin sudo.
Uso: python verificar_identidad_fanin.py <carpeta_salida>
"""
import json
import subprocess
import sys
import time
from pathlib import Path

from campana_r3 import ssh

EDADES = r'''
import json, time, urllib.request
d = json.load(urllib.request.urlopen("http://127.0.0.1:8080/wm/device/", timeout=5))
d = d.get("devices", d) if isinstance(d, dict) else d
macs = {"fa:16:3e:53:96:3e": "h1", "fa:16:3e:a1:30:9f": "h2", "fa:16:3e:e0:26:a7": "h3"}
out = {}
for dev in d:
    for m in dev.get("mac", []):
        if m.lower() in macs:
            out[macs[m.lower()]] = {"visto_hace_s": round(time.time() - dev.get("lastSeen", 0) / 1000, 1),
                                    "puntos": [(p.get("switchDPID"), p.get("port")) for p in dev.get("attachmentPoint", [])]}
print(json.dumps({"t": time.time(), "hosts": out}))
'''


def edades():
    out, _ = ssh("ctl", "python3 -", entrada=EDADES)
    return json.loads(out.strip().splitlines()[-1])


def main():
    salida = Path(sys.argv[1]); salida.mkdir(parents=True, exist_ok=True)
    limite = time.time() + 20 * 60
    while True:
        antes = edades()
        viejos = {h: v["visto_hace_s"] for h, v in antes["hosts"].items() if v["visto_hace_s"] > 320}
        print(time.strftime("%H:%M:%S"), {h: v["visto_hace_s"] for h, v in antes["hosts"].items()}, flush=True)
        if viejos or time.time() > limite:
            break
        time.sleep(15)
    subprocess.run([sys.executable, "-B", "-u", "campana_fanin.py", str(salida), "--solo", "C2"], check=True)
    despues = edades()
    (salida / "edades_device_manager.json").write_text(
        json.dumps({"antes": antes, "despues": despues, "hosts_mayores_a_300s": viejos}, indent=1), encoding="utf-8")
    print("antes:", antes["hosts"], "\ndespues:", despues["hosts"], flush=True)


if __name__ == "__main__":
    main()
