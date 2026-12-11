#!/bin/bash
# G2 - E5 en h1: pone una ruta temporal al internet de prueba (203.0.113.0/24) por el plano
# de datos (ens4 -> gw 192.168.10.254), ejecuta el cliente como ubuntu y quita la ruta al final.
# No cambia la ruta por defecto ni el DNS del sistema.
# Ejecutar: sudo bash ~/g2-demo/e5_h1.sh [repeticiones]
set -u
REPS=${1:-10}
[ "$(id -u)" -eq 0 ] || { echo "Ejecutar con sudo"; exit 1; }
[ "$(hostname)" = "h1" ] || { echo "Solo para h1"; exit 1; }
cleanup() {
  ip route del 203.0.113.0/24 via 192.168.10.254 dev ens4 2>/dev/null
  echo "ruta de prueba retirada: $(ip route show 203.0.113.0/24 | wc -l) restantes"
}
trap cleanup EXIT INT TERM
ip route replace 203.0.113.0/24 via 192.168.10.254 dev ens4
echo "== ruta de prueba: $(ip route get 203.0.113.53 | head -1)"
HERE=$(cd "$(dirname "$0")" && pwd)   # e5_client.py y e5_dns.py van junto a este script
runuser -u ubuntu -- python3 -u "$HERE/e5_client.py" --reps "$REPS" --out /tmp/e5-cliente.jsonl
chmod 644 /tmp/e5-cliente.jsonl
