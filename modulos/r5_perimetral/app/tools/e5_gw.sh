#!/bin/bash
# G2 - E5 en gw: levanta el "internet de prueba" en el exterior simulado y abre el paso
# h1 (192.168.10.1) <-> 203.0.113.0/24 en el firewall del gateway. Todo es temporal:
# al terminar (o con Ctrl-C) retira las IPs, las reglas nft y los servidores.
# Ejecutar: sudo bash ~/g2-demo/e5_gw.sh [segundos]
set -u
NS=g2-p03-exterior
DEV=p03-wan1
SECS=${1:-900}
TAG="g2-r5-e5"
DIR=/tmp/r5-e5
HERE=$(cd "$(dirname "$0")" && pwd)   # e5_exterior.py y e5_dns.py van junto a este script
IPS="203.0.113.53 203.0.113.70 203.0.113.71 203.0.113.80"
[ "$(id -u)" -eq 0 ] || { echo "Ejecutar con sudo"; exit 1; }
[ "$(hostname)" = "gw" ] || { echo "Solo para gw"; exit 1; }
ip netns list | grep -q "^$NS" || { echo "No existe $NS"; exit 1; }

cleanup() {
  echo "== Limpieza"
  [ -n "${SRV:-}" ] && kill "$SRV" 2>/dev/null
  for ip in $IPS; do ip netns exec "$NS" ip addr del "$ip/24" dev "$DEV" 2>/dev/null; done
  for h in $(nft -a list chain ip lab6_gestion forward | grep "comment \"$TAG\"" | sed -E 's/.*# handle ([0-9]+).*/\1/'); do
    nft delete rule ip lab6_gestion forward handle "$h"
  done
  echo "reglas $TAG restantes: $(nft list chain ip lab6_gestion forward | grep -c "$TAG")"
  echo "IPs de prueba restantes: $(ip netns exec "$NS" ip -4 -br addr show dev "$DEV")"
  echo "G2_E5_GW_LIMPIO"
}
trap cleanup EXIT INT TERM

echo "== 1. IPs del internet de prueba en $NS"
for ip in $IPS; do ip netns exec "$NS" ip addr add "$ip/24" dev "$DEV" 2>/dev/null || true; done
ip netns exec "$NS" ip -4 -br addr show dev "$DEV"

echo "== 2. Paso en el firewall (temporal, comentario $TAG)"
nft insert rule ip lab6_gestion forward iifname "ens4" oifname "p03-wan0" ip saddr 192.168.10.1 ip daddr 203.0.113.0/24 counter accept comment "\"$TAG\""
nft insert rule ip lab6_gestion forward iifname "p03-wan0" oifname "ens4" ip daddr 192.168.10.1 ct state established,related counter accept comment "\"$TAG\""
nft list chain ip lab6_gestion forward | grep "$TAG"

echo "== 3. DNS y sitios falsos ($SECS s)"
mkdir -p "$DIR"; chmod 755 "$DIR"
ip netns exec "$NS" python3 -u "$HERE/e5_exterior.py" --seconds "$SECS" > "$DIR/exterior.jsonl" 2>&1 &
SRV=$!
sleep 2
tail -n 2 "$DIR/exterior.jsonl"
echo "Listo. Ahora ejecuta el cliente en h1. Esta ventana se cierra sola al terminar."
wait "$SRV"
SRV=""
