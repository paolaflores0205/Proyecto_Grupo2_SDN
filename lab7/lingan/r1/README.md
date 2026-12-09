# Medición en vivo de R1 (8.2 y 9.2)

`medicion_r1.py` mide desde h1, h2 y h3:

- la latencia del login con desglose;
- los logins por segundo;
- el bloqueo distribuido de LoginGuard;
- la auditoría de los intentos.

Se corre desde la PC, en una terminal. Dura unos 8 a 10 minutos con la VM app normal.

## Antes de correrlo

- **La VM app debe estar normal.** El script mide el steal y avisa si pasa de 30 %. Si está alto, los tiempos salen inflados y no sirven para el informe.
- **Se necesitan dos cuentas de prueba activas:**
  - **A:** con acceso al LMS (rol estudiante o docente). Al final queda **bloqueada 15 minutos** por la prueba de LoginGuard.
  - **B:** otra cuenta, para comprobar que el bloqueo de A no la afecta. Es opcional.
- **Las contraseñas** se escriben en la terminal con `getpass`, así que no se ven. Viajan solo por la entrada estándar del SSH hacia el agente. Nunca quedan en disco, en logs ni en la línea de comandos, y el agente se borra de h1, h2 y h3 al terminar.

## Cómo correrlo

```powershell
python C:\Users\ASUS\Desktop\PROYECTOSDN\lab7\lingan\r1\medicion_r1.py
```

Opciones: `--ciclos 20` (ciclos de login/logout), `--capacidad 60` (segundos de la prueba de capacidad) y `--max-conexiones 24`.

**Choque con R3 «todos a uno».** La fase 3 abre 4 conexiones al portal por vuelta (formulario, login, panel, logout) desde h1, h2 y h3 a la vez. R3 bloquea cuando 2 o más orígenes abren 30 o más conexiones cada uno al mismo destino en 10 s, así que sin límite bloquearía los propios hosts de la medición. Por eso la fase 3 se limita a 24 conexiones por host en cualquier ventana de 10 s (verificado con una simulación: máximo 24). Los logins/s que resultan son la capacidad **sin activar R3**, no la capacidad máxima del portal; `--max-conexiones 0` quita el límite, pero solo tiene sentido con «todos a uno» en observación. Al final pregunta si quieres exportar `auth_events` con sudo; para eso escribes tu contraseña de sudo de app.

## Qué mide

| Fase | Qué hace | Para qué sección |
| --- | --- | --- |
| 0 | Steal de app, formulario y CSRF desde h1–h3 sin credenciales; `/health` | Condiciones |
| 1 | 20 handshakes TCP/TLS, 10 `/health` (costo de la sincronización con la red), 10 verificaciones scrypt en app | 8.2: desglose de la latencia |
| 2 | 20 ciclos desde h1: formulario → POST /login (303) → primer acceso al LMS → panel → logout → corte del LMS. Sondea en paralelo las reglas de sesión de h1 en sw2 (tabla 10, prioridad 500/501) | 8.2 latencia; 9.2 R1-V1 |
| 3 | h1, h2 y h3 en bucle de login/logout durante 60 s | 8.2: logins/s |
| 4 | Cuenta A: 4 fallos desde h1 y 4 desde h2 → intento con la clave correcta desde h2 y h3 (se espera 429) → cuenta B desde h3 (se espera 303) | 8.2 % de inválidos bloqueados; 9.2 R1-V2 |
| 5 | Log de acceso del portal en la ventana; opcionalmente `auth_events` con sudo | 9.2 R1-V3 |

**Resultados:** carpeta `medicion_r1_<fecha>/` con estos archivos:
- `datos.json`: datos crudos, sin contraseñas.
- `resumen.json`: medianas, p95 y conteos.
- `sondeo_sesion_sw2.jsonl`.
- `log_acceso_portal.txt`.
- `auth_events_ventana.txt` (si se exportó).

## Verificado sin credenciales (09/12/2026)

- **Formulario:** h1, h2 y h3 obtienen el formulario (200), el token CSRF y la cookie.
- **LMS sin sesión:** inaccesible desde los tres (*default deny*).
- **Sondeo:** el sondeo de reglas en el controlador funciona; reconoce la tabla 10 como `0xa`.
- **Análisis:** probado con datos sintéticos.
- **Pendiente:** el login real; solo lo puede correr Luis con sus cuentas de prueba.
