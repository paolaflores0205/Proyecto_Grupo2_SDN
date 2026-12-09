# Diagnóstico: 503 «Database unavailable» con logins simultáneos (09/12/2026)

## Síntoma

En la fase de capacidad de la medición de R1 (`medicion_r1_20261209_1401`), h1, h2 y h3 iniciaron sesión a la vez con la misma cuenta de prueba. 4 de 17 POST /login recibieron 503. El portal solo registró:

```
ERROR in vnrt_portal_paso4: Database unavailable; portal denied request
```

El log de errores de MySQL (`/var/log/mysql/error.log`) no tiene nada en esa ventana (14:05 UTC). El último evento es el reinicio de las 10:04 por la actualización automática.

## Causa

Hay dos tiempos límite que no encajan:

1. **El login retiene un bloqueo por cuenta.** `vnrt_portal_paso5.login()` llama a `MySQLFailureStore.acquire_locks(username, ip, timeout=5)` (`access/mysql_adapters.py`), que hace `SELECT GET_LOCK('sdn-r1-acct-<usuario>', 5)` y `GET_LOCK('sdn-r1-term-<ip>', 5)`. Los suelta en el `finally`, después de verificar la contraseña con scrypt (~0,9 s) y de sincronizar las reglas con la red (`policy_sync`, ~0,6 s; varios segundos con carga). Un segundo login de la **misma cuenta** espera hasta 5 s a que el primero termine.
2. **La conexión corta a los 3 s.** `db()` en `vnrt_portal_paso4.py` abre PyMySQL con `read_timeout=3`. Si el `GET_LOCK` sigue esperando a los 3 s, PyMySQL cierra la conexión (`OperationalError 2013, Lost connection`). Esa excepción es `pymysql.MySQLError`, y el manejador `database_error` la convierte en 503 «Database unavailable» sin registrar el error real.

**Confirmación con los tiempos medidos:** los 4 503 tardaron 3207, 3267, 3274 y 3728 ms, justo el límite de 3 s más el costo de la solicitud. Los 13 logins correctos tardaron entre 2,0 y 9,8 s: consiguieron el bloqueo antes de los 3 s y después lo retuvieron mientras se verificaba la contraseña y se sincronizaba la red. No se reprodujo de forma aislada, porque reproducirlo requiere credenciales de la base o fallos de login que bloquearían los terminales.

## Alcance

- **Pasa:** con la misma cuenta desde varios terminales a la vez, o con dos envíos casi simultáneos desde el mismo terminal (doble clic), si el primero tarda más de 3 s.
- **No pasa:** con cuentas distintas en terminales distintos, porque no comparten bloqueo. Es el caso normal de la demo.
- **No es un problema de la base de datos:** MySQL estuvo disponible todo el tiempo. El mensaje del portal confunde.

## Propuesta (para quien mantiene el portal; no se tocó nada)

Cualquiera de estas dos opciones lo resuelve. La primera es la más pequeña:

1. **Que el bloqueo espere menos que la conexión:** `acquire_locks(..., timeout=2)` en `vnrt_portal_paso5.login()`. Si no consigue el bloqueo en 2 s, `GET_LOCK` devuelve 0, se lanza `RuntimeError` → `PolicyUnavailable`. Sigue siendo un 503, pero con el mensaje «…Vuelve a intentar cuando se recupere» en lugar de «El repositorio no está disponible». Mejor todavía sería un mensaje propio, por ejemplo «Hay otro inicio de sesión en curso para esta cuenta; vuelve a intentar en unos segundos».
2. **O dar a esa conexión más margen:** abrir la conexión del login con `read_timeout` mayor que la espera del bloqueo más el trabajo que hace mientras lo retiene (por ejemplo, 10 s).

Además, conviene que `database_error` registre la excepción real (`app.logger.error('Database unavailable: %r', error)`), para que el próximo caso se diagnostique desde el log.

**Prueba de aceptación:** repetir la fase 3 de `medicion_r1.py` (misma cuenta desde h1, h2 y h3) y comprobar que no aparece ningún 503 «Database unavailable».
