#!/bin/bash
set -euo pipefail
TMP_ET=$(mktemp)
TMP_SP=$(mktemp)
TMP_OUT=$(mktemp)
trap 'rm -f "$TMP_ET" "$TMP_SP" "$TMP_OUT"' EXIT

curl -fsS --max-time 25 https://rules.emergingthreats.net/blockrules/compromised-ips.txt -o "$TMP_ET"
curl -fsS --max-time 25 https://www.spamhaus.org/drop/drop.txt -o "$TMP_SP"

{
  cat /etc/sdn-r5/blacklist_local.txt
  echo "# --- Emerging Threats Compromised IPs ($(date -u +%Y-%m-%dT%H:%M:%SZ)) ---"
  cat "$TMP_ET"
  echo "# --- Spamhaus DROP ---"
  sed 's/;/#/g' "$TMP_SP"
} > "$TMP_OUT"

chown ubuntu:ubuntu "$TMP_OUT"
chmod 644 "$TMP_OUT"
mv "$TMP_OUT" /var/lib/sdn-r5/blacklist.txt
curl -fsS -X POST http://127.0.0.1:9451/r5/feed/reload
echo
