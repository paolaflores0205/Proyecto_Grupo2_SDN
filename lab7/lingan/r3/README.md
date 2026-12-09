# R3 · Preparación de mediciones y validación

## Bloque 0 · Borrador para acordar con Adrián

El [esquema](incidente.schema.json) y los [dos ejemplos ficticios](incidentes_ejemplo.jsonl) proponen un objeto JSON por línea y por decisión. `id_incidente` agrupa decisiones del mismo incidente e `id_decision` es único por decisión. Un reintento de exportación conserva ambos IDs.

- `t_primer_evento` es la hora de la primera observación asociada, si está disponible. `t_alerta` es la hora de la alerta del IDS y `t_decision` la hora de la decisión del receptor. Todas se expresan en UTC con sufijo `Z`.
- `t_regla_verificada` se toma al observar la regla instalada en el switch de acceso. `vence_en` es la caducidad programada, según el tiempo de instalación y el timeout configurado. La comprobación de recuperación se anota en la corrida.
- `sin_bloqueo` registra decisiones como origen de confianza o identidad insuficiente. `error_mitigacion` registra un fallo al aplicar o verificar la regla. Ambos quedan fuera del cálculo de latencia de mitigación y se incluyen en el recuento de resultados.
- Antes de cerrar el contrato, acordar los códigos de amenaza y motivo, la lista de confianza, las fuentes de reloj y cómo asociar cada corrida con sus incidentes. Propuesta para la matriz: guardar inicio, fin, origen e identificadores correlacionados.

## Bloque 1 · Línea base y matriz

La [primera medición en VNRT](linea_base_openflow.json) se tomó el 05/12 a las 10:17 de Lima por SSH al controlador. Se consultaron los contadores de sw2 y sw3 y se calcularon las tasas para los puertos de acceso de h1–h5 durante unos 30 s, sin generar carga. Cada puerto recibió 0 bytes del host y le entregó 316 bytes. Los campos `rx_*` y `tx_*` se interpretan desde el switch.

Los contadores de OpenFlow dan volumen por host. Para los umbrales del IDS se necesita además una ventana de tráfico legítimo con eventos `flow` de P03. Registrar el inicio y fin de la observación, la actividad legítima de cada host y la cobertura del espejo de su switch de acceso. Analizar puertos y destinos distintos por origen según las ventanas y filtros del detector que se acuerden con Adrián. El campo `flow.start` permite ubicar los inicios de flujos observados. [Formato EVE de Suricata](https://docs.suricata.io/en/suricata-8.0.6/output/eve/eve-json-format.html)

La revisión inicial por SSH del 05/12 encontró 273 alertas históricas y 1 083 registros de estadísticas en el EVE dedicado de P03, con cero eventos `flow`. La última alerta de esa revisión era del 19/11 a las 21:13 de Lima. La salida EVE estaba configurada únicamente para `alert`. Abajo se registra el resultado posterior a habilitar `flow`.

### Cambio de configuración validado para P03

En `/etc/sdn-p03/suricata.yaml`, agregar `flow` a la lista `types` de la salida `eve-log` dedicada:

```diff
     filename: eve.json
     types:
     - alert
+    - flow
```

El 05/12 se ejecutó `suricata -T` con Suricata 7.0.3, las reglas actuales de P03 y una copia temporal de esa configuración. La prueba terminó con código 0. Luis aplicó el cambio a las 12:05 de Lima. Se comprobó por SSH que `alert` y `flow` están habilitados, el IDS dedicado arrancó y su colector sigue activo. El respaldo quedó en `/etc/sdn-p03/suricata.yaml.r3-prev.zGucAg`.

El [aplicador](activar_eve_flow_p03.sh) quedó copiado y validado en la VM de Suricata. Su modo de aplicación verifica la configuración, guarda un respaldo y reinicia solo `sdn-p03-ids.service`. Si el arranque falla, recupera la configuración previa. Ejecutar en la sesión SSH de Suricata con el permiso de administrador del equipo:

```bash
sudo bash /home/ubuntu/r3-flow.uXW4ug/activar_eve_flow_p03.sh --aplicar
```

En la [verificación en vivo de los espejos](espejos_sw2_sw3.json), el puerto espejo de sw2 transmitió 23 paquetes y su receptor `t5rx31` recibió 26. En sw3 el espejo transmitió 3 paquetes y `t5rx32` recibió 3. Las lecturas provienen de dos máquinas y describen actividad durante la ventana, sin identificación de cada paquete. Ambas interfaces tenían hilos de captura de P03 según el registro de arranque.

### Primera captura del IDS dedicado

El 05/12 a las 12:07 de Lima, las nueve consultas de h1–h3 al portal respondieron con HTTP 200. Las nueve se cruzaron por IP y puerto con eventos `flow` de P03 registrados por `t5rx31` (sw2). El máximo en 10 s para cada uno fue un destino y un puerto, dentro de esta muestra del portal. [Corridas](linea_base_p03_pruebas.json) · [Eventos correlacionados](linea_base_p03_eve.json)

Los doce intentos de HTTPS directo a LMS y Notas agotaron el tiempo de espera. Ambos servicios devolvieron HTTP 200 al consultarlos localmente por SSH en h5 y h4. En esa ventana, P03 registró 21 flujos por `t5rx31`, con nueve cerrados y doce en estado `new`. La guía de exposición del grupo indica iniciar sesión como docente desde h1 para habilitar su acceso a LMS. [Guía del grupo](../../../guia_exposicion_R5_Luis.md)

### Captura con la sesión docente

El 05/12 a las 12:27 de Lima se inició sesión como docente desde h1 y el portal devolvió HTTP 200 para el panel con LMS y Notas. Se hicieron tres consultas HTTPS a cada servicio y las seis devolvieron HTTP 200. P03 registró las seis conexiones en `t5rx31` (sw2) y las mismas seis en `t5rx32` (sw3). El cruce por IP, puerto y tiempo identifica seis conexiones únicas y doce registros de sensor. [Corridas autenticadas](linea_base_p03_docente_casos.json) · [Eventos de ambos espejos](linea_base_p03_docente_eve.json)

En una segunda ventana se consultaron el portal, LMS y Notas desde h1 con HTTP 200 en los tres servicios. El puerto espejo de sw3 transmitió 37 paquetes y la interfaz `t5rx32` recibió 51. Los contadores incluyen la actividad de la ventana en cada equipo. Se correlacionaron las tres conexiones con P03 por los cuatro campos IP/puerto, aplicando un margen de dos segundos para las diferencias de reloj entre el registro local y VNRT. La muestra dio tres destinos y un puerto de destino por origen en una ventana móvil de 10 s. El subcaso de captura de tráfico legítimo de ambos switches queda verificado. Los umbrales de detección requieren una muestra representativa de la intranet y la validación de la versión generalizada. [Contadores y consultas](linea_base_sw3_docente.json)

### Ventana con actividad HTTPS legítima

El 05/12 a las 11:51 de Lima se hicieron tres consultas al portal por host. h1–h3 tuvieron nueve respuestas HTTP 200. h4 y h5 tuvieron seis fallos de conexión en total. Sus interfaces de datos tenían ruta directa al portal y la resolución ARP para el portal quedó en estado `FAILED`. La consulta a Floodlight mostró reglas ARP para el portal y h1–h3 en sw2. En sw3 no aparecieron reglas ARP para h4 o h5 con el portal y se observó una regla general de descarte de prioridad 50 en la tabla 0. Confirmar con Matthew si el acceso al portal desde h4 y h5 está previsto por su política antes de ensayar R3 en sw3. [Registro de las consultas HTTPS](linea_base_portal.json)

Se cruzaron los cuatro campos IP/puerto y la ventana de inicio de las nueve conexiones exitosas con ambos registros EVE. El sensor secundario registró las nueve por `ens4`. En P03 se encontraron cero. El máximo de la muestra secundaria fue un destino y un puerto por host en ventanas móviles de 10 s, consistente con consultar un solo servicio. La muestra verifica la actividad del portal desde sw2 y permite verificar el cálculo. Para fijar umbrales hacen falta más tipos de tráfico legítimo y cobertura confirmada en el EVE de P03. [Cruce con EVE](linea_base_eve_portal.json)

`resumir_flows.py` recibe un EVE JSONL y delimita las observaciones por el campo `flow.start`, origen y red de destino. Calcula los máximos de destinos y puertos distintos en ventanas móviles por host. Los hosts sin eventos quedan con máximos nulos. Ejemplo con la sintaxis para procesar una futura captura de P03:

```powershell
python resumir_flows.py eve-legitimo.jsonl --origen h1=192.168.10.1 --red-destino 192.168.10.0/24 --desde 2026-12-05T16:51:42Z --hasta 2026-12-05T16:52:06Z
```

| Caso | Comprobación | Evidencia esperada | Estado de R3 |
|---|---|---|---|
| R3-01 | Tráfico legítimo de h1–h5 | Ocho conexiones de h1–h3 y respuestas de h4/h5 por sus espejos | Verificado en monitor. [Recorrido](../../../sdn-r3/evidencias/monitor-recorrido-vnrt-20261205.json) · [Espejos de ingreso](../../../sdn-r3/evidencias/r3-ingreso-validado.json) |
| R3-02 | Origen, switch y puerto | MAC y puerto de ingreso verificados en sw2 y sw3 | Verificado en VNRT. [Atribución en sw3](../../../sdn-r3/evidencias/r3-ingreso-validado.json) |
| R3-03 | Mitigación temporal y recuperación | Regla observada, paquetes descartados, vencimiento y recuperación | Pruebas controladas en [sw2](../../../sdn-r3/evidencias/mitigacion-controlada-vnrt-20261205.json) y [sw3](../../../sdn-r3/evidencias/mitigacion-controlada-sw3-vnrt-20261205.json) |
| R3-04 | Origen de confianza o identidad insuficiente | Decisión con motivo y sin instalación de regla | Verificado en pruebas unitarias. [Casos](../../../sdn-r3/test_general_r3.py) |
| R3-05 | Continuidad del servicio de control | Notas en HTTP 200 con bloqueo hacia LMS y LMS en HTTP 200 con bloqueo desde Notas | Verificado en las dos pruebas controladas de R3-03 |
| R3-06 | Detección, falsos positivos y tiempos | Corridas etiquetadas, versión y decisiones correlacionadas | Medido en vivo el 08/12: escaneo de puertos 5/5, barrido TCP 1/1, barrido ICMP 0/4 (ver nota), 0/6 corridas legítimas con alerta; alerta → regla mediana 710 ms. [Campaña](campana_20261208/resumen.json) · [Informe local 06/12](../../../sdn-r3/evidencias/evaluacion-local-20261206.json) |
| R3-07 | Capacidad y recursos | Tasas procesadas, retraso, errores, CPU y memoria bajo carga documentada | Medido el 08/12: 1800 conexiones legítimas en 133 s (pico 90 alertas/s), 0 lotes con error, 0 falsos positivos y escaneo bajo carga bloqueado en 1,48 s; receptor 17 % de CPU (mediana) y 27,8 MiB. [Capacidad](capacidad_20261208/resumen_capacidad.json) |
| R3-08 | Mitigación automática del motor desplegado | Incidente del receptor, misma regla verificada en Floodlight, expiración y continuidad del control | Verificado de punta a punta el 08/12 con el receptor en servicio: escaneo real de h3 a h5, regla en sw2 durante 30 s y portal en HTTP 200. [Prueba real](e2e_escaneo_real_vnrt-20261208.json) · [Instancia aislada 06/12](../../../sdn-r3/evidencias/mitigacion-automatica-controlada-vnrt-20261206.json) |

Para cada corrida, guardar identificador, caso, versión, origen, inicio y fin en UTC, resultado esperado, resultado observado, IDs correlacionados y ruta de evidencia. Los casos positivos sin alerta cuentan en el denominador de detección. Para falsos positivos, registrar tanto la proporción de ventanas legítimas con alerta como la proporción de alertas atribuibles a esas ventanas, mediante denominadores explícitos. Calcular detección desde el inicio documentado del caso hasta `t_alerta`, y mitigación desde `t_alerta` hasta `t_regla_verificada`.

Los estados de la tabla se refieren a la versión generalizada. La [prueba 3.3.2 del piloto](../../../handoff_r3/codigo_piloto_p03/evidencias/vnrt-20261123.json) aporta evidencia histórica de recuperación y continuidad de LMS y Notas.

El subcaso de monitoreo R3-01 pasó en VNRT el 05/12. Suricata registró las ocho conexiones legítimas y el receptor las clasificó como observaciones. También identificó seis copias del segundo espejo. El 06/12 se comprobó la secuencia de mitigación y recuperación con una entrada sintética de diagnóstico. El receptor en servicio estaba en `enforce` y su bitácora de operación quedó sin incidentes de esa prueba aislada. [Recorrido de monitor](../../../sdn-r3/evidencias/monitor-recorrido-vnrt-20261205.json) · [Prueba automática](../../../sdn-r3/evidencias/mitigacion-automatica-controlada-vnrt-20261206.json)

## Bloque 4 · Cálculo listo para las corridas

`metricas_r3.py` toma las decisiones JSONL con el esquema propuesto y una bitácora de corridas JSONL. Cada corrida lleva `id_corrida`, `tipo` (`positiva` o `legitima`), `inicio`, `fin` e `incidentes` (lista de IDs). Para las positivas también se especifica la `amenaza` esperada. Registra `incidentes: []` en las corridas completas que no generaron una decisión del receptor. Usa un par de archivos por versión desplegada.

```powershell
python metricas_r3.py corridas-vnrt.jsonl decisiones-vnrt.jsonl
```

El informe muestra los denominadores, casos con bloqueo verificado, media y p95 por rango más próximo en milisegundos, y los incidentes que quedaron sin correlacionar. Las cifras de R3 dependen de los registros de la versión desplegada. La capacidad, CPU y RAM requieren su propia medición.

La evaluación local del 06/12 dejó seis corridas positivas simuladas y tres corridas legítimas obtenidas del registro de VNRT. En esa evaluación se detectaron los seis casos positivos y no hubo alertas en las tres corridas legítimas. Se conservaron las decisiones y el origen de los datos para repetir el cálculo. [Evaluación del receptor](../../../sdn-r3/evidencias/evaluacion-local-20261206.json)

## Prueba de punta a punta en VNRT (08/12)

El 08/12 a las 16:00:52 UTC, h3 (192.168.10.3, sw2 puerto 5) intentó 40 conexiones TCP a h5 (puertos 8080–8119) en 1,02 s. Suricata generó las alertas, el colector las envió por mTLS y el receptor en servicio (modo `enforce`) registró el incidente `escaneo_puertos` con acción `bloqueo_verificado`. La regla de prioridad 30000 en sw2 (puerto 5, MAC e IP de h3, TCP hacia h5, descarte) apareció a las 16:00:54,43 y se retiró sola a las 16:01:24, a los 30 s. Los tiempos fueron 1206 ms de la alerta a la decisión y 388 ms de la decisión a la regla verificada (1,6 s en total). Una segunda decisión del mismo escaneo quedó como `sin_bloqueo` por `mitigacion_activa`, sin duplicar la regla. El portal respondió HTTP 200 desde h1 y h3 antes, durante y después. [Evidencia](e2e_escaneo_real_vnrt-20261208.json) · [Registros crudos](e2e_20261208_crudo/)

h5:8080 tampoco responde a h3 fuera del bloqueo (política de acceso), por lo que la prueba del descarte es la regla observada en la tabla de sw2.

## Campaña de corridas etiquetadas en VNRT (08/12)

Se lanzaron ataques reales y tráfico legítimo desde h1–h5 contra el receptor R3 en servicio (modo `enforce`), sin sudo y sin eventos sintéticos. Cada corrida guarda origen, inicio, fin, resultado del agente y una comprobación del portal desde otro host. En paralelo se registraron la bitácora de incidentes, las reglas de prioridad 30000 de sw2 y sw3 (sondeo cada 1 s desde el controlador) y la CPU y RAM de P03. Scripts: [campana_r3.py](campana_r3.py), [campana_icmp.py](campana_icmp.py), [analizar_campana.py](analizar_campana.py) y [capacidad_r3.py](capacidad_r3.py). Resultado: [resumen.json](campana_20261208/resumen.json).

| Corrida | Origen | Estímulo | Resultado |
| --- | --- | --- | --- |
| L1, L2, L3, L6 | h1, h2, h3, h3 | 15 consultas al portal (1/s) | Sin alertas; 15/15 HTTP 200 |
| L4 | h1 | Portal, LMS y Notas cada 2 s durante 16 s | Sin alertas |
| L5 | h2 | Ráfaga de 100 consultas al portal (5 en paralelo) | Sin alertas; 100/100 HTTP 200 |
| P1, P2, P3 | h1, h2, h3 | 40 puertos de h5 o h4 | Bloqueo verificado en sw2, 30 s |
| P4 | h4 | 40 puertos de h1 | Bloqueo verificado en sw3, 30 s |
| P5 | h5 | Barrido TCP/443 a .1, .2, .3 y .254 | Bloqueo verificado en sw3 hacia 192.168.10.0/24, 30 s |
| P7 | h1 (reincidente) | 40 puertos de h4 | Bloqueo verificado en sw2, **60 s** (escalamiento) |
| B1 / B2 | h2 | 19 / 20 puertos de h5 | Sin alerta / bloqueo (umbral = 20 puertos en 10 s) |
| P6, P6b, P6c, P6d | h5, h5, h4, h1 | Ping a 4–6 destinos | Sin decisión: el sensor solo vio 3 destinos por barrido |

- **Detección**: escaneo de puertos 5/5 (y 7/7 sumando la prueba de punta a punta y el ataque bajo carga); barrido TCP 1/1; barrido ICMP 0/4.
- **Falsos positivos**: 0 de 6 corridas legítimas con alerta; 0 de 1800 conexiones legítimas en la prueba de capacidad; 0 decisiones fuera de las corridas.
- **Tiempos** (6 bloqueos de la campaña, relojes de IDS y app sincronizados por NTP con desfase de 0,4 ms y 6,8 ms): primer paquete → alerta, mediana 4 ms; alerta → decisión, mediana 153 ms (p95 312 ms); decisión → regla verificada en el switch, mediana 557 ms (p95 949 ms); alerta → regla, mediana 710 ms (p95 1163 ms). Desde el inicio del ataque hasta la alerta pasan unos 9 ms (solo h1–h3, que tienen NTP).
- **Vencimiento**: todas las reglas desaparecieron solas, a los ~30 s o ~60 s según el escalamiento.
- **Continuidad**: el portal respondió HTTP 200 en las 15 comprobaciones hechas desde otro host tras cada corrida.
- **Barrido ICMP**: en esta topología cada host solo resuelve por ARP a otros 3 hosts de la red de datos (la política de acceso bloquea el resto), así que un barrido nunca llega a 4 destinos visibles y no supera el umbral de 4. Bajar el umbral a 3 no es recomendable: la navegación legítima de un docente toca 3 destinos (portal, LMS y Notas). Además, la firma ICMP está en modo observación y no bloquea.

### Capacidad (08/12)

h1, h2 y h3 hicieron 600 consultas HTTPS al portal cada uno, con 10 en paralelo, durante 133 s (1800/1800 HTTP 200, 13,5 conexiones/s). El límite lo puso el portal y no R3. El IDS generó 1880 alertas de observación, con un pico de 90 por segundo. El colector entregó 196 lotes sin errores y el receptor respondió los 1880 eventos. El retraso del colector llegó como máximo a 68 KB de EVE pendiente (mediana 0) y se vació. CPU (mediana en carga, frente a reposo): receptor 16,9 % (0,25 %), con un máximo de 40 %; IDS 2 % (1 %); colector 2 % (0,5 %). RAM máxima: receptor 27,8 MiB, IDS 84,9 MiB y colector 20,5 MiB. A los 15 s de carga, h4 escaneó 40 puertos de h2: la regla quedó verificada en sw3 1,48 s después de la alerta (0,63 s hasta la decisión y 0,85 s hasta la regla) y duró 60 s por reincidencia. No hubo alertas de h1–h3 durante la carga. [Resumen](capacidad_20261208/resumen_capacidad.json)

## A3 «todos a uno» en observación (08/12)

A3 se desplegó a las 17:57:22 UTC con `app-a3`, con el respaldo en `/var/backups/sdn-p03/r3-monitor-v5rxq_82`. Quedó con `fanin.alert_only: true` y R3 siguió en `enforce` para los escaneos. Las corridas se lanzaron con `campana_fanin.py` y se analizaron con `analizar_fanin.py`. Los resultados están en `campana_fanin_20261208_obs/resumen.json`.

- Las 9 corridas dieron el resultado esperado:
  - N1–N3 sin decisiones.
  - B1, con 29 conexiones por bot, sin incidente.
  - B2, con 30 por bot, con incidente.
  - C1, C2, C3 y CAP con un incidente que incluye a todos los bots.
- La alerta lleva la marca del paquete que completa la conexión n.º 30 del segundo bot. De la alerta a la decisión: mediana 226,5 ms, p95 1151,3 ms (n = 19).
- Sin mitigación, los bots saturaron el portal (4 workers):
  - En C1 el testigo obtuvo 30/33 HTTP 200.
  - En C2 cada bot obtuvo 15/40.
  - En CAP cada usuario obtuvo 175/180.
- 8 de 19 decisiones quedaron como `identidad_no_verificada`.
  - `verified_port` exige que el `lastSeen` de Floodlight tenga menos de 300 s, y con reglas proactivas solo se renueva cuando llega al controlador un paquete del host, sobre todo ARP de difusión. Al terminar, h2 llevaba 776 s sin renovarse.
  - También afecta a los escaneos de un host que ya tiene a su destino en la caché ARP.
- Se contaban paquetes SYN y no conexiones. En C3, contra el LMS que no responde, h1 y h3 sumaron 120 eventos con 40 puertos de origen distintos cada uno.

**Correcciones (08/12, 13:20 hora local).**

- **Ubicación en Floodlight:** `device_max_age_s` (3600 s en el perfil G2) acepta una ubicación más antigua si coinciden el switch y el puerto del inventario.
- **Conteo de conexiones:** el conteo de A3 usa el puerto de origen.
- **Pruebas y reproceso:** 43/43 pruebas. Al reprocesar la campaña (`evaluacion_fanin_20261208/resultado_reproceso_observacion.json`), C3 pasó de 8 a 2 decisiones y el resto no cambió.
- **Paquete:** `/home/ubuntu/r3-a3.1e5e93bc/`.
- **Parche para Adrián:** `parche_A3_todos_a_uno.diff`, regenerado sobre A2 e incluye `r3_access.py`.

**Despliegue corregido (18:29:25 UTC).**

- **Servicio:** `sdn-p03-events` está activo con los hashes 9bf5…/5379…, `device_max_age_s` en 3600 y `fanin` en observación. El respaldo quedó en `/var/backups/sdn-p03/r3-monitor-oapa2oxv`.
- **Corrida C2 de verificación (18:50:40):** bots h1, h2 y h3. Las tres decisiones salieron `correlacion_en_observacion`, con la identidad verificada. Carpeta: `campana_fanin_20261208_obs2`.
- **Lo que esta corrida no demuestra:** que se acepte un host «viejo». Durante 20 min, Floodlight renovó a cada host antes de los 300 s: el máximo fue h1 con 292 s, y al lanzar C2 los hosts tenían entre 117 y 292 s. Esa corrección la demuestra la prueba unitaria.

**Bloqueo (desde las 21:55:32 UTC, `app-a3-bloqueo`; respaldo en `/var/backups/sdn-p03/r3-monitor-_5utqupy`).** Campaña: `campana_fanin_20261208_bloqueo` (con `--bloqueo`).

- **Resultado:** 9/9 corridas correctas, 0 bloqueos a legítimos y 10 reglas verificadas en sw2.
- **Tiempos:** alerta → regla con mediana de 1304,6 ms y p95 de 2775,6 ms.
- **Escalamiento:** 30/60/120 s, observado en h1, h2 y h3.
- **Tráfico descartado:** 1932 paquetes.
- **En C2:** h3 seguía bloqueado por la regla de C1. El analizador lo cuenta como «ya contenido».
- **Hallazgo:** el portal (gunicorn con 1 worker, 2 hilos y `--timeout 30`) se detiene unos 60 s después de cada bloqueo. Las conexiones TLS de los bots quedan a medias y ocupan los dos hilos. En C1, el testigo h1 obtuvo 2/33 HTTP 200; en observación había obtenido 30/33.
