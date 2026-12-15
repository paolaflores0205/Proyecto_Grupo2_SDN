# Verificación del barrido de equipos de R3

Diagnóstico del 15 de diciembre de 2026. Se revisó la ejecución que el runner registró como terminada a las 00:57:58 de Lima. Todas las consultas de esta revisión fueron de lectura. No se lanzó otra prueba ni se cambiaron reglas de acceso, firmas o umbrales del VNRT.

## Resultado observado

La ejecución del programa está confirmada. La detección de un barrido y su mitigación no están confirmadas para esa ejecución. El código de salida correcto del programa no demuestra que las conexiones hayan alcanzado todos los destinos.

| Fuente | Evidencia obtenida |
|---|---|
| Runner | `r3_sweep`, H3, código de salida 0 y duración de 6,3 segundos. |
| Programa existente | El mensaje de cinco destinos cuenta los destinos que intenta consultar. Descarta los resultados individuales de las conexiones y emite ese mensaje aunque alguna falle. |
| EVE de Suricata | Seis observaciones TCP de H3. Se registran tres destinos distintos a las 00:57:54 y de nuevo a las 00:57:56 de Lima. |
| Destinos observados | APP/Portal, H5/LMS y H4/Notas. No se encontraron observaciones TCP hacia H1 o H2 en esa ventana. |
| Colector | Dos entregas de tres observaciones al receptor. Ambas devolvieron HTTP 200 y tres resultados `OBSERVATION_ONLY`. |
| Configuración de R3 | Modo `enforce`, umbral de cuatro destinos en diez segundos y bloqueos configurados de 60 segundos. |
| Bitácora de R3 | La consulta por la ventana de ejecución no encontró una decisión de barrido correspondiente. |

Los eventos se contrastaron en `/var/log/suricata-p03/eve.json`, las entregas en `/var/lib/sdn-p03/collector/deliveries.jsonl` y las decisiones en `/var/lib/sdn-p03/receiver/r3/r3.sqlite`, abierta en modo de lectura. La configuración se leyó de `/etc/sdn-p03/receiver.json`, extrayendo únicamente parámetros de R3.

## Comunicación entre H3 y los otros clientes

Al revisar H3, las entradas de vecinos de H1 y H2 en la interfaz de datos estaban en estado `FAILED`. Las de APP, H4 y H5 tenían direcciones MAC resueltas. La ruta de la intranet utiliza la interfaz de datos de H3.

En la lectura de SW2 se observaron permisos ARP de H3 hacia APP, H4 y H5. No se encontraron permisos ARP aplicables a ese ingreso para H1 o H2. El recorrido por defecto continúa a la tabla 10, cuya regla por defecto descarta. Esto explica la incompatibilidad entre los destinos pretendidos y los destinos TCP observables con la política de acceso consultada.

Las tablas y vecinos son una fotografía del momento de la revisión. No equivalen a una captura histórica de cada paquete de la prueba. Los contadores acumulados de los switches tampoco permiten atribuir un descarte concreto a esta ejecución.

Con las tres direcciones efectivamente observadas, el receptor no alcanza su condición de barrido. No se encontró un fallo de entrega entre el colector y el receptor en esa ventana.

## Correcciones locales de Orkestra

- Los resultados muestran por separado ejecución, señales del sensor, detección y mitigación.
- Cada resultado nuevo conserva las fechas completas de inicio y fin. La verificación exige coincidencia de tipo de incidente, origen y período.
- Una observación TCP no se presenta como detección. El mensaje del ejecutor no se presenta como bloqueo.
- La confirmación del bloqueo activo utiliza la comprobación existente de la regla exacta en el switch y su plazo restante. Una instalación histórica y una regla retirada se identifican por separado.
- La duración de ejecución y el tiempo de alerta a regla verificada tienen etiquetas distintas. Si no hay medición de mitigación, se indica expresamente.
- Los resultados conservados incluyen la hora de comprobación. La retirada de una regla no se interpreta como prueba de recuperación del servicio.
- La ficha de reproducción `r3sweep` citaba `e2e_escaneo_real_vnrt-20261208.json`. Se comprobó que ese archivo documenta un escaneo de puertos de H3 hacia H5. La secuencia de barrido queda identificada como ejemplo ilustrativo, sin tiempo ni resultado real atribuidos a esa fuente.
- La pantalla del expositor selecciona R3 al seguir un turno real de R3. El mapa utiliza las lecturas del VNRT en esa vista.

Los cambios afectan a la presentación y a la verificación de evidencia. El programa que genera la prueba y la política de acceso del VNRT no se modificaron. El ensayo real de barrido sigue pendiente de una validación completa con detección y mitigación verificadas.

## Validación y estado de carga

Pasaron 77 pruebas de Orkestra y se omitió una por requerir bloqueo de archivos Unix. Las pruebas de software cubren éxito del ejecutor sin detección, coincidencia de origen y período, evidencia histórica, lecturas caducadas, errores de mitigación y comprobación de ambos orígenes del caso coordinado. Los casos de Chrome utilizan datos locales de prueba y comprueban resultados positivos y negativos, la pantalla del expositor y anchuras móviles de 320 y 390 píxeles.

El lector actualizado se comprobó en modo de lectura contra el laboratorio. Pudo leer Suricata, el colector, la bitácora, la configuración de R3 y las reglas de SW2/SW3. El panel abierto todavía reportó `orkestra-sala-6`. Los cambios locales necesitan cargarse reiniciando el runner y reabriendo la sala. El intento anterior de reinicio automático fue rechazado por la revisión de seguridad. No se repitió ese intento durante este diagnóstico.

No se hizo commit ni push de estas correcciones.
