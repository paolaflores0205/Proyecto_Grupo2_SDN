#!/usr/bin/env bash
# =====================================================================
#  PANTALLA TESTIGO R3 — para una 2da laptop con SSH (llave) al VNRT
# ---------------------------------------------------------------------
#  Muestra EN VIVO, en una sola ventana, que el ataque lanzado desde el
#  celular esta pegando de verdad sobre el VNRT:
#    [R3-INCID]   deteccion de R3 (amenaza, origen -> destino, accion)
#    [R3-REGLAS]  regla DROP en el switch (sw2/sw3) con segundos restantes
#    [PORTAL-hX]  el portal desde cada host (000 = sin respuesta = bloqueado)
#
#  Reutiliza los mismos scripts del examen final (~/r3_demo/ver_*.sh en los
#  hosts). Solo lectura, con llave SSH, SIN sudo. Ctrl+C para salir.
#
#  Requisitos en ESTA laptop:
#    - ssh (Git Bash / WSL / Linux / Mac)
#    - la MISMA llave SSH del lab y poder alcanzar 10.20.12.231
#    - los ~/r3_demo/ver_*.sh presentes en los hosts (ya estaban en el examen)
#
#  Uso:
#    bash pantalla_testigo.sh            # todos los monitores
#    bash pantalla_testigo.sh h3         # solo detecciones+reglas+portal de h3
#    JUMP=ubuntu@10.20.12.231 bash pantalla_testigo.sh
# =====================================================================
set -u

JUMP="${JUMP:-ubuntu@10.20.12.231}"
SSH_OPTS="-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3"

command -v ssh >/dev/null 2>&1 || { echo "ERROR: no encuentro 'ssh' en esta laptop."; exit 1; }

# Puertos DNAT del jump host (mismos que ensayar_demo.sh del examen)
PORT_CTL=5800    # controlador (Floodlight) -> reglas R3
PORT_APP=5810    # app -> receptor R3 / incidentes
PORT_H1=5811
PORT_H2=5812
PORT_H3=5813

pids=()

# run <puerto> <comando_remoto> <color_ansi> <etiqueta>
run() {
  local port="$1" cmd="$2" color="$3" tag="$4"
  (
    ssh $SSH_OPTS "$JUMP" -p "$port" "stdbuf -oL $cmd" 2>&1 | while IFS= read -r line; do
      printf '\033[%sm[%-10s]\033[0m %s\n' "$color" "$tag" "$line"
    done
  ) &
  pids+=("$!")
}

cleanup() { echo; echo "cerrando pantalla testigo..."; kill "${pids[@]}" 2>/dev/null; exit 0; }
trap cleanup INT TERM

TARGET="${1:-all}"   # all | h1 | h2 | h3

echo "======================================================================"
echo " PANTALLA TESTIGO R3  ·  VNRT vía $JUMP   (Ctrl+C para salir)"
echo " Lanza un ataque desde el celular y mira abajo en vivo:"
echo "   amarillo=deteccion R3   rojo=regla DROP en switch   cyan=portal"
echo "======================================================================"

# Deteccion + reglas: siempre (son la prueba de que R3 reacciona)
run "$PORT_APP" "bash ~/r3_demo/ver_incidentes.sh" "1;33" "R3-INCID"
run "$PORT_CTL" "bash ~/r3_demo/ver_reglas_r3.sh"  "1;31" "R3-REGLAS"

# Portal desde los hosts atacantes (000 cuando R3 los bloquea)
case "$TARGET" in
  h1)  run "$PORT_H1" "bash ~/r3_demo/ver_portal.sh" "1;36" "PORTAL-h1" ;;
  h2)  run "$PORT_H2" "bash ~/r3_demo/ver_portal.sh" "1;36" "PORTAL-h2" ;;
  h3)  run "$PORT_H3" "bash ~/r3_demo/ver_portal.sh" "1;36" "PORTAL-h3" ;;
  *)   run "$PORT_H3" "bash ~/r3_demo/ver_portal.sh" "1;36" "PORTAL-h3"
       run "$PORT_H2" "bash ~/r3_demo/ver_portal.sh" "1;36" "PORTAL-h2" ;;
esac

wait
