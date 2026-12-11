#!/bin/bash
# Demo R3: consulta el portal cada 2 s y muestra el código HTTP (000 = sin respuesta).
while true; do
  printf "%s  %s  portal -> %s\n" "$(date +%H:%M:%S)" "$(hostname)" \
    "$(curl -sk -m2 -o /dev/null -w '%{http_code}' https://192.168.10.10/)"
  sleep 2
done
