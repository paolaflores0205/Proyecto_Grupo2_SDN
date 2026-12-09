# Borrador para el informe final · R3 «todos a uno» (Luis Lingán)

Texto para pegar en el documento del grupo. Las cifras de 8.4 y 9.4 salen de `campana_fanin_20261208_obs/resumen.json`.

---

## 5.2 R3 — Ataques «todos a uno» y bots en la intranet

**Amenaza.** Varios hosts internos comprometidos (bots) envían solicitudes coordinadas al mismo servidor interno, por ejemplo al portal (192.168.10.10:443), al LMS o a Notas. Ninguna solicitud por separado es anómala: cada bot se comporta como un cliente HTTPS. El ataque se reconoce por la coincidencia de varios orígenes intensos hacia el mismo destino. Este caso se distingue de los otros dos mecanismos del proyecto:

- El escaneo de R3 busca muchos puertos o destinos desde un solo origen.
- R4 actúa por volumen de tráfico (bit/s y paquetes/s) hacia h4 y h5.

Las solicitudes de un bot son pequeñas y no alcanzan los umbrales de R4.

**Sensor.** Se reutiliza la cadena de R3. Los espejos de sw2 y sw3, incluidos los espejos de ingreso de h4 (`r3rx323`) y h5 (`r3rx324`), envían copias a la instancia Suricata P03. Como el tráfico va cifrado con HTTPS, el sensor no inspecciona el contenido. Usa los metadatos de cada conexión con la firma 1103001, que marca el inicio de una conexión TCP dentro de la intranet: IP y MAC de origen, destino, puerto e interfaz de captura. El colector agrupa hasta 64 eventos y los entrega por mTLS al receptor `sdn-p03-events` en la VM app (`192.168.0.20:9443/r3/events`). La correlación por destino no necesitó firmas nuevas en Suricata.

**Correlación.** El receptor mantiene una ventana deslizante de 10 s por cada combinación de destino, puerto y protocolo. Para cada una cuenta las conexiones de cada origen. Declara un ataque coordinado (`ataque_coordinado`) cuando al menos dos orígenes abren 30 conexiones o más cada uno dentro de la ventana. Los umbrales se calibraron con las mediciones del 08/12:

- Un usuario del portal abrió entre 9 y 10 conexiones en 10 s.
- Una avalancha legítima tiene muchos orígenes, pero pocas conexiones por origen, y no cumple el criterio.
- Un único origen intenso (60 conexiones en 10 s) tampoco lo cumple, porque falta la coordinación.

Mientras el incidente sigue abierto (60 s), un bot que alcanza el umbral algo después se incorpora al mismo incidente. Las copias de un mismo paquete llegadas por dos espejos se cuentan una sola vez. Una conexión se identifica por su puerto de origen, así que los SYN retransmitidos (el cliente reintenta cuando el servidor no contesta) no cuentan como conexiones nuevas: en la observación del 08/12, C3 tenía 120 eventos pero solo 40 conexiones reales.

**Identidad del origen.** Antes de actuar, cada participante se vincula a un puerto físico:

- **h1–h3 (sw2):** se vinculan por las asignaciones de Kea (IP–MAC) y la verificación del puerto en Floodlight.
- **h4 y h5 (sw3):** se vinculan por su IP estática y el espejo de ingreso de su puerto.

Si la identidad no se puede verificar, la decisión queda registrada sin bloqueo (`identidad_no_verificada`). La ubicación de Floodlight se acepta si se vio en los últimos `device_max_age_s` = 3600 s. Floodlight solo renueva `lastSeen` cuando recibe un paquete del host en el controlador (ARP), y con flows proactivos un host activo puede pasar más de 5 min sin renovarlo: en la observación, 8 de 19 decisiones quedaron sin verificar con el límite inicial de 300 s. El riesgo de aceptar una ubicación de hasta 1 h es bajo porque la política de acceso de sw2 ya fija `in_port`, `eth_src` e `ipv4_src` por host: un equipo que suplanta la IP desde otro puerto es descartado por la tabla 0 antes de llegar al servidor. Las direcciones de confianza (portal, gateway y red de gestión) se registran sin bloqueo (`origen_de_confianza`).

**Mitigación selectiva.** Cada bot recibe su propia regla OpenFlow en la tabla 0 de su switch de acceso, con:

- prioridad 30000;
- coincidencia `in_port`, `eth_src`, `ipv4_src`, `ipv4_dst` /32 e `ip_proto`, sin acciones (descarte);
- `hard_timeout` de 30 s.

Solo se corta el tráfico de ese bot hacia el servidor atacado. Los demás usuarios y el resto de los servicios del bot siguen funcionando. Si el mismo puerto reincide dentro de 600 s, el bloqueo sube a 60 s y luego a 120 s. Antes de dar la decisión por cumplida, el receptor confirma la regla en Floodlight (`bloqueo_verificado`). Si no puede confirmarla, registra `error_mitigacion`, y la limpieza periódica del receptor retira la entrada al vencer su plazo.

**Registro de incidentes.** Cada ataque genera un `id_incidente`, y cada participante una decisión `id_decision = <id_incidente>-N`. Las decisiones se guardan en `incidentes.jsonl` y en SQLite con el esquema común de R3:

| Grupo | Campos |
| --- | --- |
| Identidad | amenaza, origen (IP y MAC), destino, switch, puerto |
| Tiempos | `t_primer_evento`, `t_alerta`, `t_decision`, `t_regla_verificada` |
| Resultado | acción, motivo, nombre de la regla y vencimiento |

Con estos tiempos se calculan las métricas de 8.4 y se reconstruye cada caso de 9.4.

**Despliegue.** La función se activa con el bloque `fanin` de la configuración del receptor. El subcomando `preparar_monitor_r3.py app-a3` reemplaza solo `r3_general.py` si la versión activa coincide con la revisada. Guarda un respaldo y restaura la versión anterior si el servicio no arranca. Sin el bloque `fanin`, el receptor se comporta igual que la versión anterior. Primero se activó en observación (`alert_only`), donde la decisión se registra como `correlacion_en_observacion` sin instalar reglas. Después de calibrar se pasó a bloqueo con `app-a3-bloqueo` (08/12/2026, 21:55 UTC). Los subcomandos copian `r3_general.py` y `r3_access.py` y ajustan el bloque `fanin` y `device_max_age_s`.

**Efecto sobre el servidor protegido.** Bloquear a un bot a mitad de una conexión deja esa conexión abierta en el servidor, porque el servidor ya no recibe los paquetes del bot. En la campaña de bloqueo, el portal (gunicorn con 1 worker y 2 hilos) quedó sin hilos libres durante ~60 s tras cada bloqueo, y un usuario legítimo sin regla (h1) pasó de 30/33 respuestas correctas en observación a 2/33. R3 decidió bien, pero el servicio se degradó. Se reprodujo de forma aislada en app y se corrigió en la configuración del portal: 4 workers × 32 hilos (09/12/2026), con 100 % de respuestas en la reproducción con 40 conexiones a medias. Al repetir C1 y CAP con bloqueo en el portal real (09/12/2026, 13:44 UTC, steal de app 13–19 %), el usuario sin regla obtuvo 33/33 y 180/180 respuestas correctas; detalle en `campana_fanin_20261209_portal4x32_b/RESULTADO.md`. Lección de diseño: la mitigación por descarte en el switch necesita servidores con tiempo límite o capacidad suficiente para las conexiones que quedan colgadas. La solución de fondo es un proxy que corte las conexiones inactivas.

---

## 8.4 Métricas de R3 — filas de «todos a uno»

Fase de observación del 08/12/2026, de 17:58 a 18:09 UTC, con A3 en `alert_only`. Campaña: `campana_fanin_20261208_obs/`.

| Métrica | Resultado |
| --- | --- |
| Detección de ataques coordinados | 4/4 corridas (C1, C2, C3, CAP); en cada una se identificaron todos los bots |
| Umbral | 29 conexiones por bot: sin incidente (B1). 30 conexiones: incidente (B2) |
| Falsos positivos | 0/3 corridas legítimas (N1–N3). 0 decisiones contra testigos y contra el usuario h1 durante CAP |
| Cruce del umbral → alerta | ≤ 1 ms: la alerta lleva la marca del paquete que completa la conexión n.º 30 del segundo bot |
| Alerta → decisión | Mediana 226,5 ms, p95 1151,3 ms (n = 19); primera decisión de B2, C1 y C2: 138,5 / 230,6 / 218,0 ms |
| Impacto del ataque sin mitigar | Testigo h1 en C1: 30/33 HTTP 200. Bots de C2: 15/40 HTTP 200 cada uno. Usuarios en CAP: 175/180 HTTP 200 |
| Recursos | Receptor: CPU mediana 3 %, máximo 81,2 %, RSS 27,4 MiB. Suricata P03: 1 %, 84,9 MiB. Colector: 1 %, 20,5 MiB |

**Fase de bloqueo** (08/12/2026, de 21:56 a 22:08 UTC; campaña `campana_fanin_20261208_bloqueo/`, mismas corridas):

| Métrica | Resultado |
| --- | --- |
| Detección y mitigación | 5/5 ataques contenidos (B2, C1, C2, C3, CAP), con 10 reglas verificadas en sw2. En C2, h3 ya estaba bloqueado por la regla de C1 y no se reprocesó. |
| Falsos positivos | 0/4 corridas sin ataque (N1–N3 y B1); 0 bloqueos a testigos o al usuario h1 |
| Alerta → regla verificada | Mediana 1304,6 ms, p95 2775,6 ms (n = 10). Primer bot de cada incidente: mediana 1,01 s; las reglas de un incidente se instalan una tras otra |
| Alerta → decisión | Mediana 228,8 ms, p95 416,5 ms |
| Escalamiento por reincidencia (600 s) | h3: 30 → 60 → 120 s; h2: 30 → 60 → 120 → 120 s; h1: 30 → 60 s. La vida observada de cada regla coincide con su `hard_timeout` (± 1 s) |
| Tráfico descartado | 1932 paquetes en 9 reglas. En B2, 0: los bots ya habían terminado sus 30 conexiones |
| Recursos | Receptor: CPU mediana 2,5 %, máximo 78,4 %, RSS 27,7 MiB. Suricata P03: 84,9 MiB. Colector: 20,5 MiB |
| Continuidad del portal | Ver hallazgo 4: el portal se detuvo unos 60 s después de cada bloqueo |

## 9.4 Pruebas de R3 — fila «Solicitudes coordinadas y registro»

| Prueba | Procedimiento | Resultado esperado | Resultado obtenido |
| --- | --- | --- | --- |
| Unitarias A3 | 16 pruebas en `test_fanin_r3.py` y las 23 previas de R3 | Todas pasan | 39/39 en Windows y en la VM app (Python 3.12.3) |
| Reproceso | 2409 EVE reales del 08/12, con y sin A3 | Escaneos sin cambios; ningún legítimo marcado | Decisiones A2 idénticas; 0 corridas legítimas con `ataque_coordinado` |
| N1–N3 (VNRT) | 3 usuarios × 10 solicitudes; 1 usuario × 60; 2 usuarios × 20, en 10 s | Sin incidente | 0 decisiones |
| B1 / B2 (VNRT) | h2 y h3 con 29 y con 30 solicitudes al portal en 5 s | B1 sin incidente; B2 con incidente | Como se esperaba |
| C1–C3, CAP (VNRT) | 2–3 bots × 40 solicitudes en 5 s al portal o al LMS; CAP con usuarios a 1,5 sol./s | Un incidente con todos los bots; registro por participante | Observación: 4/4 incidentes con todos los bots; 19 decisiones en `incidentes.jsonl` |
| Bloqueo (VNRT) | Las mismas 9 corridas, con `alert_only: false` | Bots bloqueados en su puerto de acceso; legítimos sin bloqueo; escalamiento | 9/9 corridas correctas, 10 reglas verificadas, escalamiento 30/60/120 s, 0 bloqueos a legítimos |

**Hallazgos de la fase de observación.** Ambos se corrigieron el 08/12, antes de pasar a bloqueo. Hay 43 pruebas unitarias, y cada corrección tiene una prueba que falla si se quita. La verificación en VNRT está pendiente.

1. **8 de 19 decisiones quedaron como `identidad_no_verificada`.**
   - La verificación del puerto pide que Floodlight haya visto el host en los últimos 300 s.
   - Con reglas proactivas, ese registro solo se renueva cuando llega al controlador un paquete del host, sobre todo ARP de difusión.
   - Por eso h2 llevaba 776 s sin renovarse.
   - En C3, h1 y h3 pasaron a verificarse en cuanto hicieron ARP hacia el LMS.
2. **R3 contaba paquetes SYN y no conexiones.**
   - Contra el LMS, que no responde, cada conexión retransmitió su SYN.
   - h1 y h3 sumaron 120 eventos con 40 puertos de origen distintos cada uno.
   - **Corrección:** se cuentan puertos de origen distintos. Al reprocesar la campaña, C3 pasó de 8 decisiones a 2 y el resto no cambió.
3. **Corrección de la identidad.** La antigüedad aceptada del Device Manager pasa a ser configurable (`device_max_age_s`): 300 s por omisión, como antes, y 3600 s en el perfil G2, que es el tiempo en que Floodlight retira un dispositivo inactivo. Se siguen exigiendo un solo dispositivo y un solo punto de conexión, que coincidan con el switch y el puerto del inventario. En sw2, la política de acceso solo deja pasar tráfico con el `in_port`, la `eth_src` y la `ipv4_src` del host, así que una MAC suplantada desde otro puerto se descarta en el switch.
4. **Portal retenido tras el bloqueo.** El portal corre en gunicorn con 1 worker, 2 hilos y `--timeout 30`.
   - **Qué pasa:** al instalar la regla, las conexiones TLS que los bots ya habían abierto quedan a medias, porque el portal espera datos que el switch descarta. Los dos hilos quedan ocupados hasta que gunicorn reinicia el worker. Durante unos 60 s el portal no responde a nadie.
     - En C1, el testigo h1, que no tenía regla, cayó a 2/33 HTTP 200 desde las 22:01:52.
     - En CAP, los usuarios fallaron de 22:06:43 a 22:07:40.
     - En observación, sin bloqueo, el testigo de C1 había obtenido 30/33.
   - **De quién depende:** es la capacidad del portal frente a conexiones a medio abrir, no una decisión equivocada de R3. Se corrige en la configuración del portal, por ejemplo con más hilos, workers asíncronos o un tiempo límite para el handshake TLS.   - **Reproducción y propuesta:** con un gunicorn de prueba en la VM app, 10 conexiones mudas dejaron sin servicio la configuración actual (5/54 consultas exitosas). Con 4 workers × 16 o 32 hilos se mantuvo el 100 % de las consultas, incluso con 40 conexiones mudas. La propuesta para el responsable del portal está en `propuesta_portal/propuesta_capacidad_portal.md`.
