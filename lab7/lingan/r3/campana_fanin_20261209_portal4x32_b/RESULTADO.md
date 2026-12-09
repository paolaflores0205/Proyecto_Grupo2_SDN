# Repetición de C1 y CAP con bloqueo — 09/12/2026, 13:44–13:48 UTC

Objetivo: confirmar en el portal real que la nueva configuración (gunicorn 4 workers × 32 hilos) elimina la retención del portal tras un bloqueo de R3 (defecto R3-A4 del 08/12).

Condiciones:
- CPU robado en app: 13–19 % antes de la corrida y 14 % después (rango normal del 05 al 08/12). La corrida `campana_fanin_20261209_portal4x32` (01:52 UTC) se descartó por el steal de 55–76 %; ver su `NO_VALIDA.md`.
- Desfase de reloj máximo: 1,02 s (app).
- Portal y adaptador R1 rearrancados a las 13:42:36 UTC tras la caída de las 09:23 (actualización automática de MySQL).
- Comando: `python campana_fanin.py campana_fanin_20261209_portal4x32_b --solo C1,CAP --bloqueo`.

## Resultados (analizar_fanin.py)

| Corrida | Participante | 08/12 con bloqueo (1×2) | 09/12 con bloqueo (4×32) | 08/12 observación |
|---|---|---|---|---|
| C1 | testigo h1 (sin regla) | 2/33 | **33/33** | 30/33 |
| C1 | bot h2 / bot h3 | 25/40 · 27/40 | 40/40 · 40/40 | 31/40 · 32/40 |
| CAP | usuario h1 (sin regla) | 93/180 | **180/180** | 175/180 |
| CAP | usuario h2 / usuario h3 (mismo host que un bot) | 93/180 · 93/180 | 94/180 · 95/180 | 175/180 · 175/180 |
| CAP | bot h2 / bot h3 | 13/40 · 14/40 | 21/40 · 24/40 | 25/40 · 24/40 |

- Detección: 2/2 corridas correctas; en cada una se identificaron h2 y h3 y no hubo decisiones contra h1 (4 decisiones en total, todas sobre 192.168.10.2 y .3).
- Reglas verificadas en sw2: 4 (C1: 30 s; CAP: 60 s por reincidencia).
- Tiempos (n = 4 decisiones): alerta → decisión mediana 674 ms (p95 906 ms); decisión → regla mediana 1257 ms; alerta → regla mediana 1,93 s (p95 2,99 s); arranque de bots → alerta mediana 2,69 s (n = 2).
- Recursos: receptor `sdn-p03-events` en app, CPU mediana 10 %, máx. 71 %, RSS máx. 27,7 MiB; IDS y colector ≤ 9,5 % CPU.

## Lectura

1. **Defecto R3-A4 corregido:** el usuario sin regla mantuvo el 100 % de respuestas en ambas corridas (antes 2/33 y 93/180). El portal ya no queda retenido tras el bloqueo.
2. **En C1 los bots completaron sus 40 solicitudes:** el ataque dura 5 s y la regla llega ~2 s después de la alerta; con el portal ya sin retención, las solicitudes previas a la regla se atienden. La regla sí quedó instalada y verificada.
3. **Límite de diseño, no defecto:** en CAP, los usuarios legítimos de h2 y h3 bajan a ~52 % porque comparten host con un bot y el bloqueo es por IP de origen durante 60 s (reincidencia). Es el efecto esperado de bloquear el host atacante; no afecta a otros hosts. En el 08/12 quedaba oculto porque el portal se retenía para todos.
