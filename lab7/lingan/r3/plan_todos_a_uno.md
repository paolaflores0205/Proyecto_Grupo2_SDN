# Plan de implementación – R3 "todos a uno" y bots en intranet (informe 5.2)

> Responsable: Luis Lingán. El código base es de Adrián (`sdn-r3`): se le avisa antes de desplegar.
> Fecha del plan: 08/12/2026. Presentación final: 11/12/2026.

## 1. Qué se va a detectar

**Ataque coordinado ("todos a uno")**: dos o más hosts internos abren muchas conexiones al **mismo servidor y puerto** en la misma ventana de tiempo (bots de una botnet interna, inundación coordinada de solicitudes).

Con HTTPS el sensor no ve el contenido. Solo ve los metadatos de cada conexión: origen (IP, MAC y espejo de ingreso), destino, puerto y hora del SYN (firma 1103001, que ya existe y que el colector ya reenvía). La detección usa entonces **dos condiciones a la vez**:

| Condición | Valor inicial (perfil VNRT) | Por qué |
| --- | --- | --- |
| Orígenes distintos hacia el mismo `destino:puerto` | **≥ 2** | En la maqueta solo hay 3 clientes que llegan al portal; se deja uno como testigo legítimo |
| Conexiones de **cada** origen participante en la ventana | **≥ 30** | Separa bots de una avalancha legítima: muchos usuarios, pero pocas conexiones cada uno |
| Ventana | **10 s** | La misma que el resto de R3 |

**Calibración con datos reales del 08/12** (EVE de P03, máximo de conexiones de un origen a un `destino:puerto` en 10 s):

| Tráfico | Máximo por origen | Orígenes simultáneos | ¿Dispararía? |
| --- | --- | --- | --- |
| Usuario normal (L1, L2, L3, L6: 1 consulta/s) | 9–10 | 2 | No |
| Navegación mixta (L4) | 4 | 1 | No |
| Ráfaga de un solo usuario (L5: 100 consultas) | 60 | 2, pero el otro con 1 | No: un solo origen supera 30 |
| Carga sintética de capacidad (3 hosts × 600 consultas) | 70 | 3 | **Sí**: es justamente un patrón de bots. Se reetiqueta y la capacidad se vuelve a medir con tasas de usuario real |

En un campus, el perfil sube (por ejemplo ≥ 10 orígenes). Los tres parámetros son configurables en `r3-g2.json`.

**Respuesta**: R3 pone una regla DROP de prioridad 30000 en el **switch de acceso de cada bot**: solo esa IP, MAC y puerto, solo TCP y solo hacia ese servidor (`/32`). Usa la misma escalera que el resto de R3 (30 → 60 → 120 s si reincide en 10 min). Los testigos y los usuarios con pocas conexiones no se tocan. Las IP de confianza se registran como `origen_de_confianza` y no se bloquean.

**Registro**: un solo `id_incidente` para todo el ataque y una decisión por bot (`id_decision` = `…-1`, `…-2`…), con amenaza `ataque_coordinado`, en la misma bitácora JSONL que ya usan las métricas.

**Lo que no cubre** (para el informe): bots lentos por debajo del umbral, contenido de las solicitudes HTTPS y ataques de volumen (bytes), que son de R4. Los bots que prueban contraseñas en el portal los frena LoginGuard de R1 (8 fallos en 900 s por cuenta o por terminal).

## 2. Cambios de código

Todo en `sdn-r3/`. Antes se guarda una copia de la versión desplegada (A2) y al final se genera un parche para Adrián.

1. **`r3_general.py`**
   - Clase nueva `FanInWindow(seconds, min_sources, per_source)`: por `(destino, puerto, protocolo)` guarda `(hora, MAC de origen)` de los últimos 10 s. Devuelve los participantes y la hora del primer evento cuando hay ≥ 2 orígenes con ≥ 30 conexiones cada uno, y después vacía la ventana.
   - En `GeneralR3.__init__`: leer y validar `fanin = {window_s, min_sources, per_source, alert_only}`. Si falta, la función queda apagada, así que el comportamiento actual no cambia.
   - En `process()`: cada observación TCP válida (con vínculo verificado y sin suplantación) alimenta también la ventana por destino. Si dispara, se crea el incidente y una decisión por participante.
   - Refactor mínimo: sacar a una función `_decidir()` la parte de verificar identidad, confianza y modo y llamar a `_mitigate`, para reutilizarla por cada bot.
   - `_mitigate`: el nombre de la regla pasa a salir del `id_decision` (`g2-r3-` + 24 hex), para que dos bots del mismo incidente en sw2 no choquen de nombre. Sigue cumpliendo la validación de `AccessSwitch`.
   - Sin spam: si el bot ya tiene una regla activa, sus eventos siguientes no generan otra decisión.
2. **`r3-g2.json`**: agregar el bloque `"fanin": {"window_s": 10, "min_sources": 2, "per_source": 30, "alert_only": true}`. `alert_only` arranca en `true` (solo registra) y se pasa a `false` tras la calibración en vivo.
3. **`preparar_monitor_r3.py`**: subcomando nuevo `app-a3`, con el mismo patrón de `app-a2`:
   - verifica el hash de la versión A2 instalada;
   - copia `r3_general.py`;
   - agrega `fanin` a `/etc/sdn-p03/receiver.json`;
   - guarda un respaldo, reinicia `sdn-p03-events` y comprueba `/health`;
   - si algo falla, restaura todo solo.

   No hay cambios en Suricata ni en el colector: la firma 1103001 ya llega.

## 3. Pruebas

**Unitarias** (archivo nuevo `test_fanin_r3.py`, para no tocar las de Adrián, con switches en memoria):

| Caso | Esperado |
| --- | --- |
| h2 y h3 con 30 SYN cada uno al portal:443 en 10 s | 2 decisiones `bloqueo_verificado`, mismo `id_incidente`, reglas distintas en sw2 (puertos 4 y 5) hacia 192.168.10.10/32 |
| h1, h2 y h3 con 10 SYN cada uno (avalancha legítima) | Ninguna decisión |
| Un solo origen con 60 SYN | Ninguna decisión de `ataque_coordinado` |
| Bots h2 y h3 con testigo h1 de 3 conexiones | h1 no aparece en el incidente |
| 29 frente a 30 conexiones por origen | No / sí |
| Origen de confianza entre los participantes | `origen_de_confianza`, sin regla |
| Copias del segundo espejo | No cuentan doble |
| Modo `monitor` o `alert_only` | Se registra sin instalar regla |
| Reincidencia en 10 min | 60 s |
| Bot con regla activa sigue enviando | Sin decisiones repetidas |

Además, **las 23 pruebas actuales tienen que seguir pasando** (el escaneo de puertos no cambia).

**Evaluación offline**: pasar por el motor nuevo los EVE reales del 08/12. L1–L6 deben dar 0 decisiones; la carga sintética debe dar `ataque_coordinado`.

## 4. Despliegue (con tu sudo)

1. ✅ Paquete copiado a app en `/home/ubuntu/r3-a3.bef62de0/` (08/12). La revisión sin `--apply` dio «Validación correcta para app-a3: 2 cambios pendientes», con la versión A2 activa (a339bc…).
2. `sudo python3 /home/ubuntu/r3-a3.bef62de0/preparar_monitor_r3.py app-a3 --apply` deja la correlación con `alert_only: true`.
3. Una corrida de calibración en vivo (solo registra).
4. `sudo python3 /home/ubuntu/r3-a3.bef62de0/preparar_monitor_r3.py app-a3-bloqueo --apply` activa el bloqueo. Luego se comprueba `enforce`.
5. Para volver atrás, `app-a3-retirar --apply` quita el bloque `fanin` y el receptor vuelve a comportarse como A2. El código A2 y la configuración previa quedan en `/var/backups/sdn-p03/r3-monitor-*`.

### Estado al 08/12 (implementación terminada, sin desplegar)

- El código está en `sdn-r3/`: `r3_general.py`, `preparar_monitor_r3.py` (`app-a3`, `app-a3-bloqueo`, `app-a3-retirar`), `r3-g2.json` (bloque `fanin`) y README (sección A3).
- Pruebas: 39/39 en Windows y en Python 3.12.3 de la VM app. Son las 23 de Adrián, sin cambios, más 16 nuevas en `test_fanin_r3.py`.
- Reproceso de 2409 EVE reales: escaneos y barridos idénticos a A2, 0 corridas legítimas con `ataque_coordinado`, y CARGA agrupada (h1, h3, h2) en un incidente.
- Respaldo A2: `respaldo_sdn-r3_A2_20261208/`. Parche para Adrián: `parche_A3_todos_a_uno.diff`, que se aplica limpio sobre A2.

## 5. Validación en VNRT (corridas con ID, como la campaña del 08/12)

| ID | Estímulo | Esperado |
| --- | --- | --- |
| C1 | Bots h2 + h3 → portal:443, 40 conexiones c/u en ~5 s; h1 consulta cada 2 s | 2 bloqueos en sw2; h1 sigue en 200; h2 y h3 sin portal ~30 s |
| C2 | Bots h1 + h2 + h3 → portal:443 | 3 bloqueos |
| C3 | Bots h1 + h3 → h5:443 (LMS) | 2 bloqueos hacia .101/32 |
| C4 | Repetir C1 antes de 10 min | Bloqueos de 60 s |
| N1 | Avalancha legítima: h1–h3, 10 conexiones c/u en 10 s | 0 decisiones |
| N2 | Usuario pesado: h2 con 60 conexiones | 0 decisiones de `ataque_coordinado` |
| N3 | Dos usuarios moderados: 20 c/u | 0 decisiones |
| B1/B2 | 29 / 30 conexiones por bot | No / sí |
| CAP | Capacidad con tasas de usuario real (3 hosts × 1–2 conexiones/s) más un ataque C1 en medio | 0 falsos positivos; C1 detectado bajo carga |

Las métricas salen con `metricas_r3.py` (detección, falsos positivos con denominador, detección = inicio → alerta, mitigación = alerta → regla). También se repite un escaneo de la campaña del 08/12 como regresión.

## 6. Entregables

- Código, pruebas y parche para Adrián (`sdn-r3/`).
- Evidencia: `lab7/lingan/r3/campana_todos_a_uno_<fecha>/`.
- Informe: 5.2 (diseño, sensor con HTTPS, correlación, respuesta y registro), filas nuevas en 8.4 y la fila "Solicitudes coordinadas y registro" de 9.4.
- Demo: paso extra en `guia_demo_R3.md` (bots h2 + h3 contra el portal, testigo h1).

## 7. Cronograma

| Día | Trabajo |
| --- | --- |
| **Hoy 08/12** | Aviso a Adrián · implementación · pruebas unitarias · evaluación offline · paquete de despliegue |
| **09/12** | Despliegue en `alert_only` (tu sudo) · calibración · paso a bloqueo · campaña C/N/B/CAP · métricas |
| **10/12** | Redacción de 5.2, 8.4 y 9.4 · guion y ensayo de la demo |
| **11/12** | Presentación |

## 8. Riesgos

| Riesgo | Mitigación |
| --- | --- |
| Romper R3 dos días antes | Función apagada si falta la configuración, 23 pruebas previas, arranque en `alert_only` y restauración automática |
| Choque con el trabajo de Adrián | Aviso previo, archivo de pruebas aparte, parche revisable |
| Falso positivo con dos usuarios intensos a la vez | Umbral de 30 por origen, por encima de lo medido en uso real (10), y bloqueo corto de 30 s |
| R4 reacciona a las mismas corridas | 40 conexiones por bot son pocos bytes, lejos del límite de R4 (5 Mb/s). Se revisa la bitácora de R4 en la campaña |

## 9. Mensaje sugerido para Adrián

> Adrián, para el 5.2 del informe (todos a uno / bots) le agregué a R3 una correlación por destino. Si 2 o más hosts abren 30 o más conexiones cada uno al mismo servidor:puerto en 10 s, se bloquea a cada uno en su switch de acceso, con la misma escalera 30/60/120 s. No cambia el escaneo de puertos: tus 23 pruebas siguen pasando sin tocarlas, más 16 nuevas en un archivo aparte (`test_fanin_r3.py`). Si falta el bloque `fanin` en la configuración, la función queda apagada. Reprocesé los EVE reales del 08/12: tus decisiones salen idénticas y ninguna corrida legítima se marca. Te paso el parche (`parche_A3_todos_a_uno.diff`, toca `r3_general.py`, `preparar_monitor_r3.py`, `r3-g2.json` y el README). Lo desplegaría con un subcomando `app-a3`, igual a tu `app-a2` (respaldo y restauración), primero solo registrando, y lo pasaría a bloqueo después de calibrar. ¿Te parece bien o prefieres revisarlo antes?
