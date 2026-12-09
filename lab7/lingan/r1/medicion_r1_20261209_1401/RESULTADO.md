# Medición en vivo de R1: 09/12/2026, 14:01–14:07 UTC

Corrida por Luis desde la PC con `medicion_r1.py`. Cuenta A: `estudiante_demo`; cuenta B no usada. CPU robado (steal) en app al inicio: 10 %. Portal en gunicorn 4 × 32, rearrancado a las 13:42 UTC. Las contraseñas no están en ningún archivo de esta carpeta (se comprobó con grep).

## Latencia (desde h1, n = 20 ciclos)

| Tramo | Mediana | p95 |
|---|---|---|
| TCP | 2,3 ms | 10,4 ms |
| TLS | 76 ms | 222 ms |
| GET formulario | 70 ms | 273 ms |
| POST /login hasta 303 | 2315 ms | 3468 ms |
| scrypt en app (10 verificaciones aparte) | 916 ms | 1463 ms |
| /health (sincronización de reglas) | 569 ms | 1474 ms |
| 303 → primer acceso al LMS | 12,6 ms | 15,1 ms |
| GET panel | 1036 ms | 1275 ms |
| POST logout | 872 ms | 1710 ms |
| logout → corte del LMS | ≤ 0,3 s | (ya cortado en el primer sondeo, cuyo tiempo límite es 0,3 s) |

- 20/20 ciclos con 303. El LMS estaba bloqueado antes de cada login (20/20).
- En el sondeo de sw2 (cada 0,5 s), las 2 reglas de sesión de h1 (tabla 10) ya están antes de que llegue el 303 y desaparecen antes de que llegue la respuesta del logout, en los 20 ciclos. Al final quedan 0 reglas. Hay una salvedad: el sondeo y h1 usan relojes distintos (desfase < 1 s).

## Capacidad (h1, h2 y h3 a la vez, 60 s, máx. 24 conexiones por host cada 10 s)

- 13 logins correctos (h1 4, h2 5, h3 4), o sea 0,22 logins/s. Mediana 7,1 s por login, p95 9,3 s.
- 4 POST /login con **503**. El portal registró `ERROR ... Database unavailable; portal denied request` (14:05:06–14:05:47, h1 y h2). Los tres terminales usaban la misma cuenta a la vez. Causa diagnosticada después: el bloqueo por cuenta (`GET_LOCK`, espera de 5 s) choca con el `read_timeout=3` de la conexión; ver `../diagnostico_503_login_concurrente.md`.
- El límite de 24 conexiones no llegó a actuar: con ~4–5 logins por minuto por host, cada host quedó muy por debajo.

## LoginGuard (R1-V2)

- 8/8 fallos con 401 (4 desde h1 y 4 desde h2).
- Con la clave correcta después de eso: 429 desde h2 y 429 desde h3. Bloqueos correctos 2/2. Bloqueos indebidos: 0 de 33 logins legítimos.
- Desbloqueo estimado: 14:21:10 UTC.

## Auditoría (R1-V3)

- `auth_events` en la ventana: 33 valid_r1, 33 logout_r1 y 8 invalid, con IP y hora.
- Log de acceso: 33 POST /login 303, 33 POST /logout 303, 8 401, 2 429 y 4 503. Los 429 y los 503 no quedan en `auth_events` (limitación ya descrita en la 4.2).

## Volcado al informe (09/12/2026)

- 8.2: Tabla 8.3 (intentos, bloqueos correctos e indebidos, latencia, tasa) y un párrafo con la interpretación.
- 9.2: Tabla 9.3 (V1, V2 y V3 en PASS), frase de ejecución y cierre del antecedente.
- 9.1: R1-V1, V2 y V3 en PASS con evidencia.
