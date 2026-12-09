#!/usr/bin/env bash
# Ensayo automático de la demo de R3 (guia_demo_R3.md, secciones 3 y 3b). Solo SSH con llave, sin sudo.
# Corre los mismos scripts que T1-T6 y guarda lo que mostraría cada terminal en ensayo_demo_<fecha>/.
set -u
cd "$(dirname "$0")"
out=ensayo_demo_$(date -u +%Y%m%d_%H%M); mkdir -p "$out"
S="ssh -o BatchMode=yes -o ConnectTimeout=10 ubuntu@10.20.12.231 -p"
DUR=${1:-230}
echo "salida: $out"
$S 5800 "timeout $DUR bash ~/r3_demo/ver_reglas_r3.sh" > "$out/T1_reglas_ctl.log" 2>&1 &
$S 5810 "timeout $DUR bash ~/r3_demo/ver_incidentes.sh" > "$out/T2_incidentes_app.log" 2>&1 &
$S 5811 "timeout $DUR bash ~/r3_demo/ver_portal.sh" > "$out/T3_portal_h1.log" 2>&1 &
$S 5813 "timeout $DUR bash ~/r3_demo/ver_portal.sh" > "$out/T4_portal_h3.log" 2>&1 &
$S 5812 "timeout $DUR bash ~/r3_demo/ver_portal.sh" > "$out/T6b_portal_h2.log" 2>&1 &
sleep 10
echo "$(date -u +%T) paso 2: escaneo desde h3"
$S 5813 "python3 ~/r3_demo/escaneo.py" > "$out/T5_escaneo_h3.log" 2>&1
sleep 50
echo "$(date -u +%T) paso 3b: bots desde h3 y h2"
$S 5813 "python3 ~/r3_demo/bots.py" > "$out/T5_bots_h3.log" 2>&1 &
sleep 2
$S 5812 "python3 ~/r3_demo/bots.py" > "$out/T6_bots_h2.log" 2>&1 &
wait
echo "$(date -u +%T) fin"
