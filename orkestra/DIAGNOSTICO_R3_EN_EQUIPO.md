# Verificación de R3 · En equipo

Revisión del 15 de diciembre de 2026 mediante consultas de lectura al VNRT y pruebas locales con datos controlados. No se ejecutó un ensayo nuevo ni se modificó el generador de tráfico, la configuración de R3 o las reglas de acceso.

## Evidencia real encontrada

La bitácora contiene 20 incidentes coordinados y 52 decisiones asociadas. El incidente más reciente consultado es `r3-150520bb1a7e37bdc81797a2`, del **11 de diciembre de 2026 a las 16:04:23 de Lima**.

| Participante | Destino | Aplicación | Alerta a regla verificada | Estado posterior |
|---|---|---|---|---|
| H2 | Portal en APP | SW2, puerto 4, DROP de prioridad 30000 | 0,165 s | Instalada y retirada según la bitácora |
| H3 | Portal en APP | SW2, puerto 5, DROP de prioridad 30000 | 0,290 s | Instalada y retirada según la bitácora |

Ambas decisiones tienen el mismo identificador de incidente, el tipo `ataque_coordinado` y el mismo destino. Las reglas almacenadas corresponden a cada IP y puerto de ingreso por separado. En esa ejecución histórica el plazo programado fue de 30 segundos.

Esta evidencia confirma una detección coordinada y la verificación de ambas reglas en el laboratorio. No demuestra por sí sola que se haya completado hoy el recorrido desde dos teléfonos. Tampoco se atribuye al ensayo actual un resultado del 11 de diciembre.

## Estado actual consultado

- R3 está en modo `enforce` y la correlación coordinada tiene `alert_only` desactivado.
- La política requiere dos orígenes, con su umbral individual dentro de la ventana configurada. H2 y H3 no figuran como orígenes de confianza excluidos de mitigación.
- El plazo configurado actualmente es de 60 segundos. Es independiente del plazo histórico de la tabla anterior.
- El inventario vincula H2 y H3 a los puertos 4 y 5 de SW2 y a sus respectivas MAC. Las interfaces de datos están activas y ambos equipos tienen una dirección MAC resuelta para APP.
- El lector pudo consultar Suricata, colector, receptor, bitácora y SW2/SW3. En la lectura actual no se encontraron DROP activos de R3 para H2 o H3.
- La sala está en modo real, pero el último resultado del ejecutor disponible corresponde al barrido terminado a las 00:57:58 del 15 de diciembre. No hay un resultado reciente de `r3_group` en ese estado del runner.

## Correcciones locales de verificación y dibujo

Durante la revisión se corrigieron tres problemas de presentación o asociación de evidencia.

1. La verificación del caso coordinado exige que las decisiones de H2 y H3 pertenezcan al mismo incidente y al Portal. No combina incidentes distintos solo por coincidir en el tiempo. Una regla aplicada a un solo participante se presenta como mitigación parcial.
2. La reproducción de «En equipo» dibujaba H5 como destino. El trayecto del ensayo del celular queda representado como H2/H3 → SW2 → SW1 → SW5 → APP/Portal.
3. El mapa en vivo muestra los miembros del incidente seleccionado y su destino observado. No incorpora participantes de otro incidente ni de otro destino. Si uno de los miembros aún tiene un DROP activo confirmado, el mapa conserva la indicación de ese bloqueo en el switch.

Estas correcciones no modifican cómo se ejecutan las pruebas sobre el laboratorio.

## Pruebas y limitaciones

La batería de Orkestra ejecutó 82 pruebas, con 81 correctas y una omitida por requerir bloqueo de archivos Unix. Se comprobó que un solo visitante no forma el equipo, que no puede añadirse dos veces al mismo turno y que dos participantes comparten un único turno y resultado. También se comprobó que el turno local solo puede reclamarse una vez y que el resultado permanece visible hasta que el expositor continúa.

En Chrome, con datos locales de prueba, se verificaron dos vistas móviles con el mismo resultado, el mapa en vivo con H2/H3 y APP, el DROP en SW2 y la ruta de reproducción hacia el Portal. Los datos de estas comprobaciones de interfaz son simulados y no constituyen un ensayo nuevo del VNRT.

La versión del runner abierto sigue siendo `orkestra-sala-6`. Las correcciones locales aún necesitan cargarse en el proceso. El intento previo de reinicio automático fue rechazado por la revisión de seguridad y no se repitió durante esta revisión. No se hizo commit ni push.

## Revisión posterior de la ronda del usuario

A las 01:50 de Lima del 15 de diciembre, el navegador del usuario mostraba
«Resultado registrado» y «Evidencia del 8 de diciembre de 2026» para En equipo.
La sala reconocía dos participantes y un turno completado. El ejecutor no tenía
un resultado coordinado nuevo ni la bitácora un incidente nuevo. La ronda
completó una reproducción.

Se corrigió un indicador duplicado del Manager que podía mostrar modo real tras
reabrir una sala en reproducción. La respuesta del panel usa ahora el estado de
Room. La versión local es orkestra-sala-8. Pasaron 83 de 84 pruebas, con una
omitida por Windows. Este arreglo informa el modo efectivo y no activa pruebas
reales al reabrir la sala. Sigue pendiente cargarlo en el proceso abierto.

## Ensayo real confirmado el 15 de diciembre

Tras el reinicio en versión 8 se confirmó un ensayo real nuevo. El runner
registró r3_group desde las 02:08:57 hasta las 02:09:35 de Lima, con duración
de 38,4 segundos y código de salida 0 para H2 y H3.

El incidente r3-b878639cf32e5614d3e65c5d se registró a las 02:09:23, con H2 y H3
hacia APP/Portal. Ambas decisiones tienen bloqueo_verificado, cada una en su
puerto de SW2. La alerta a verificación fue de 0,250 s para H2 y 0,525 s para H3.
Los vencimientos programados fueron aproximadamente a las 02:10:23 y 02:10:24.
En la consulta posterior ambas reglas figuran retiradas.

La sesión móvil recibió detección coordinada confirmada y una regla por origen.
Se guardaron las fechas completas y las decisiones en
[evidencias/r3_en_equipo_20261215_020923.json](evidencias/r3_en_equipo_20261215_020923.json).

Este ensayo sí tiene evidencia nueva de ejecución, detección y reglas de
mitigación en el VNRT. La recuperación funcional del servicio y los contadores
históricos de paquetes descartados no se midieron en esta revisión. Esta
verificación fue de lectura y no generó otro ensayo.
