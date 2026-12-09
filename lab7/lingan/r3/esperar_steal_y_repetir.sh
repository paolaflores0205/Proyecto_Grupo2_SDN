#!/usr/bin/env bash
# Espera a que el CPU steal de la VM app vuelva a su nivel normal (< 25 % dos muestras seguidas)
# y entonces repite C1 y CAP con bloqueo. Máximo 3 h de espera.
cd "$(dirname "$0")"
salida=${1:-campana_fanin_20261209_portal4x32_b}
muestra() { ssh -o BatchMode=yes -o ConnectTimeout=20 -p 5810 ubuntu@10.20.12.231 "python3 -c \"
import time
r=lambda:list(map(int,open('/proc/stat').readline().split()[1:]))
a=r();time.sleep(30);b=r();d=[y-x for x,y in zip(a,b)];print(round(100*d[7]/sum(d)))\"" 2>/dev/null || echo 999; }
buenas=0
for i in $(seq 1 ${2:-200}); do
  st=$(muestra); echo "$(date -u +%H:%M:%S) steal=${st}%"
  if [ "$st" -lt 25 ]; then buenas=$((buenas+1)); else buenas=0; fi
  if [ $buenas -ge 2 ]; then
    echo "steal normal: lanzo C1 y CAP"
    PYTHONIOENCODING=utf-8 python -B -u campana_fanin.py "$salida" --solo C1,CAP --bloqueo > "$salida.log" 2>&1
    echo "campana salida=$?"; echo "steal despues=$(muestra)%"; exit 0
  fi
  sleep 150
done
echo "el steal no bajo en el tiempo de espera: no se corrio"; exit 3
