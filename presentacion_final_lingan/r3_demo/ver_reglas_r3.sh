#!/bin/bash
# Demo R3: muestra cada 1 s las reglas de R3 (prioridad 30000) en sw2 y sw3.
while true; do
  for sw in 02 03; do
    curl -s -m2 "http://127.0.0.1:8080/wm/core/switch/00:00:00:00:00:00:00:$sw/flow/json" | python3 -c "
import json, sys, time
fl = [f for f in json.load(sys.stdin).get('flows', []) if f.get('priority') == '30000']
if not fl: print(time.strftime('%H:%M:%S'), 'sw${sw#0}: sin reglas R3')
for f in fl:
    m = f['match']
    print(time.strftime('%H:%M:%S'), 'sw${sw#0}: DROP', m.get('ipv4_src'), '->', m.get('ipv4_dst'),
          '| puerto', m.get('in_port'), '| MAC', m.get('eth_src'), '| quedan', int(f['hardTimeoutSec']) - int(f['durationSeconds']), 's | paquetes descartados', f['packetCount'])"
  done
  sleep 1
done
