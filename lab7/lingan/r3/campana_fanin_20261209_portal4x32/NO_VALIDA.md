# Corrida no válida para evaluar el cambio del portal

C1 y CAP con bloqueo, 09/12/2026 de 01:52 a 01:56 UTC, con el portal ya en 4 workers × 32 hilos (desde las 00:20 UTC).

- **Por qué no vale:** la VM app tenía entre 55 y 76 % de CPU *steal*, es decir, CPU que el hipervisor no le entregó. Según `sar -u` en app (`/var/log/sysstat/sa09`), la línea base era de ~17–25 %, incluso durante la campaña de bloqueo del 08/12 a las 22:00 y después del cambio de las 00:20. El aumento empezó hacia las 01:15, antes de esta corrida e independiente de ella.
  - Controlador, IDS y h1 estaban en ~1 % de steal.
- **Efectos observados:**
  - alerta → regla subió a 34–59 s (antes, mediana de 1,3 s).
  - En C1 solo se decidió h3.
  - El portal falló para los usuarios desde el inicio de cada corrida, incluso antes de los bots.
  - El receptor registró `SSLEOFError` en la conexión del colector a las 01:53:19.
- **Qué se hizo:** no se usa en el informe. La repetición válida se corre cuando el steal vuelve a su nivel normal.
