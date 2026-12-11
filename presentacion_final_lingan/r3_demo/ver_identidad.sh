#!/bin/bash
# Demo R3: muestra como R3 verifica el vinculo IP-MAC-puerto de un origen antes de bloquearlo.
# Lee las mismas tres fuentes que el receptor: concesion de Kea, inventario de R3 y Device Manager de Floodlight.
# Solo lectura, sin sudo. Se corre en app. Uso: ~/r3_demo/ver_identidad.sh [IP]   (por omision h3, 192.168.10.3)
IP=${1:-192.168.10.3}
python3 - "$IP" <<'EOF'
import csv, json, sys, time, urllib.request
ip = sys.argv[1]
ok = True
def linea(n, texto): print(f"  {n}. {texto}")
print(f"Vinculo IP-MAC-puerto de {ip}, segun las fuentes de R3:\n")

# 1. Kea: IP -> MAC (ultima concesion vigente)
mac = None
for r in csv.DictReader(open("/var/lib/kea/kea-leases4.csv")):
    if r["address"] == ip and int(r["expire"]) > time.time():
        mac, host = r["hwaddr"].lower(), r["hostname"]
if mac:
    linea(1, f"Kea (concesion DHCP):     {ip} -> MAC {mac} ({host})")
else:
    linea(1, f"Kea (concesion DHCP):     sin concesion vigente para {ip}"); ok = False

# 2. Inventario de R3: MAC -> switch y puerto esperados
cfg = json.load(open("/etc/sdn-p03/receiver.json"))["r3"]
esperado = next((h for h in cfg["hosts"] if h["mac"] == mac), None) if mac else None
if esperado:
    linea(2, f"Inventario de R3:         MAC {mac} -> sw{int(esperado['switch'][-2:], 16)} puerto {esperado['port']}")
else:
    linea(2, "Inventario de R3:         la MAC no esta en el inventario"); ok = False

# 3. Floodlight: donde ve hoy a esa MAC y hace cuanto
limite = cfg.get("device_max_age_s", 300)
devs = json.load(urllib.request.urlopen("http://127.0.0.1:8080/wm/device/", timeout=5))
devs = devs.get("devices", devs) if isinstance(devs, dict) else devs
vistos = [d for d in devs if mac and mac in [m.lower() for m in d.get("mac", [])]]
if len(vistos) == 1 and len(vistos[0].get("attachmentPoint", [])) == 1:
    p = vistos[0]["attachmentPoint"][0]; hace = round(time.time() - vistos[0]["lastSeen"] / 1000)
    linea(3, f"Floodlight (Device Mgr):  MAC {mac} en sw{int(p['switchDPID'][-2:], 16)} puerto {p['port']}, visto hace {hace} s (limite {limite} s)")
    if not esperado or p["switchDPID"] != esperado["switch"] or int(p["port"]) != esperado["port"] or hace > limite:
        ok = False
else:
    linea(3, f"Floodlight (Device Mgr):  {len(vistos)} ubicaciones para la MAC (debe ser exactamente 1)"); ok = False

print()
if ok:
    print(f"  => ORIGEN VERIFICABLE: si {ip} ataca, R3 pone el DROP en sw{int(esperado['switch'][-2:], 16)}, puerto {esperado['port']}, con MAC {mac}.")
else:
    print(f"  => NO VERIFICABLE: R3 registraria la alerta como identidad_no_verificada y NO bloquearia.")
EOF
