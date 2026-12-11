#!/bin/bash
# G2 - Simulacro R5 desde el exterior simulado (namespace g2-p03-exterior, IP 203.0.113.2).
# Ejecutar en gw:  sudo bash ~/g2-demo/demo_attacks.sh [todo|e0|e1|e3|e4]
#   todo (por defecto): E0, E1, E3 y E4 seguidos, sincronizado con tools/demo_operator.py en app.
#   e0|e1|e3|e4: un solo escenario, para la demo a pedido del jurado; tras el bloqueo espera
#   hasta 5 min a que el presentador desbloquee desde app (demo_r5.py desbloquear 203.0.113.2).
# Solo genera peticiones HTTP inofensivas hacia el servidor de ensayo de h5 (203.0.113.1:8080 -> 192.168.10.101:8080).
set -u
NS=g2-p03-exterior
URL=http://203.0.113.1:8080
[ "$(id -u)" -eq 0 ] || { echo "Ejecutar con sudo"; exit 1; }
ip netns list | grep -q "^$NS" || { echo "No existe el namespace $NS"; exit 1; }

now() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }
ms() { date +%s%3N; }
req() { ip netns exec "$NS" curl -s -o /dev/null -w "%{http_code}" -m 3 -A "$1" "$URL$2" 2>/dev/null || true; }
reachable() { [ "$(req 'Mozilla/5.0 (demo G2 normal)' /g2-normal)" = "200" ]; }
log() { echo "[$(now)] $*"; }

wait_blocked() {   # $1 = inicio del ataque en ms, $2 = segundos maximos
  local deadline=$((SECONDS + $2))
  while [ $SECONDS -lt $deadline ]; do
    if ! reachable; then log "  -> BLOQUEADO (visto por el atacante $(( $(ms) - $1 )) ms despues del inicio)"; return 0; fi
    sleep 1
  done
  log "  -> NO se bloqueo en $2 s"; return 1
}
wait_open() {      # espera a que el operador desbloquee
  local deadline=$((SECONDS + $1))
  log "  esperando desbloqueo del operador..."
  while [ $SECONDS -lt $deadline ]; do
    if reachable; then log "  -> acceso restablecido"; return 0; fi
    sleep 2
  done
  log "  -> sigue bloqueado tras $1 s"; return 1
}

MODE=${1:-todo}
case "$MODE" in todo|e0|e1|e3|e4) ;; *) echo "Uso: sudo bash $0 [todo|e0|e1|e3|e4]"; exit 2 ;; esac
OPEN_WAIT=180; [ "$MODE" = todo ] || OPEN_WAIT=300

e0() {
  log "== E0 Trafico normal (no debe bloquearse)"
  for i in 1 2 3; do log "  GET /g2-normal -> HTTP $(req 'Mozilla/5.0 (demo G2 normal)' /g2-normal)"; sleep 1; done
}
e1() {
  log "== E1 Escaneo con Nmap NSE (severidad 1: bloqueo inmediato)"
  t0=$(ms); log "  ataque: User-Agent 'Nmap NSE' -> HTTP $(req 'Mozilla/5.0 (compatible; Nmap NSE)' /)"
  wait_blocked "$t0" 30 && wait_open "$OPEN_WAIT"
}
e3() {
  log "== E3 Busqueda de /etc/passwd (severidad 2: bloquea a la tercera en 60 s)"
  t0=$(ms)
  for i in 1 2 3; do
    log "  intento $i: GET /?file=../../../../etc/passwd -> HTTP $(req 'Mozilla/5.0 (demo G2)' "/?file=../../../../etc/passwd&n=$i")"
    [ "$i" -lt 3 ] && sleep 5
  done
  wait_blocked "$t0" 30 && wait_open "$OPEN_WAIT"
}
e4() {
  log "== E4 IP en lista negra (agregar 203.0.113.2 al feed desde app: demo_r5.py feed-agregar 203.0.113.2)"
  t0=$(ms)
  wait_blocked "$t0" 180 && wait_open "$OPEN_WAIT"
}

e0
reachable || { log "El exterior no llega al LMS: falta aplicar el camino de prueba (demo_path.py apply) o 203.0.113.2 sigue bloqueada"; exit 1; }
[ "$MODE" = e0 ] && { log "== Fin"; exit 0; }
if [ "$MODE" = todo ]; then
  e1; sleep 3; e3; sleep 3; e4
else
  "$MODE"
fi
log "== Fin del simulacro"
