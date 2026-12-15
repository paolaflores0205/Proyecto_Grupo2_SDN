# Orkestra Net · XPOSTEM · Grupo 2

La versión 9 reúne la presentación guiada y la verificación defensiva de R3 con los cinco archivos de R4 y sus tres turnos independientes. Los casos móviles de R4 reproducen evidencia histórica. El barrido ilustrativo no acredita una detección real. Véase [la guía de la sala](README.md).

## Historial del 15 de diciembre

### Presentación guiada desde el celular, 15 de diciembre de 2026

Implementada localmente, sin commit ni push. Las salas nuevas esperan el botón
del expositor para comenzar. En reproducción cada paso dura nueve segundos y el
expositor puede pausar, reanudar o avanzar. El resultado queda visible hasta que
pulse «Cerrar resultado y continuar», conservando el turno y la cola.

Los controles viven en el panel del expositor. El celular sigue el estado compartido.
Las pruebas reales conservan sus tiempos y resultados, sin avanzar por pasos
históricos en el mapa. Si vence el plazo sin resultado, se muestra sin confirmación.
La recuperación real sigue dependiendo de la telemetría disponible y no tiene una
etapa nueva de verificación automática en esta entrega.

Archivos modificados para esta función
- sala_movil.py, sala_panel.html, movil.html y orkestra_lab_runner.py.
- test_sala_movil.py añade cuatro pruebas con reloj controlado y resultado ficticio.

Validación local de Orkestra, 66 pruebas con 65 correctas y una omitida por Windows.
Comprobada la vista móvil de 390 px en Chrome con datos locales para preparación,
pausa y revisión. No se ejecutaron ensayos reales sobre el VNRT.

El runner abierto todavía reportaba orkestra-sala-6 al verificar. La revisión
automática rechazó el intento de reiniciarlo y reabrir la sala. Falta cargar la
versión orkestra-sala-7 reiniciando el runner y recargando panel y celulares.

### Diagnóstico y verificación defensiva de R3

Se documentó la ejecución de barrido terminada a las 00:57:58 de Lima del
15 de diciembre de 2026 en [DIAGNOSTICO_R3_BARRIDO.md](DIAGNOSTICO_R3_BARRIDO.md).
El colector entregó correctamente dos lotes de tres observaciones; el receptor
devolvió OBSERVATION_ONLY. Se observaron tres destinos TCP frente al umbral
configurado de cuatro en diez segundos. En la revisión de H3, H1 y H2 tenían
vecinos FAILED; los permisos ARP consultados para H3 cubrían los otros tres
destinos. El programa existente informa los intentos sin comprobar sus resultados.

Correcciones locales adicionales, sin commit ni push
- r3_evidence.py contrasta caso, origen y período de ejecución con la bitácora.
- El lector r3_live.py separa señales TCP/ICMP de alertas de firma y conserva la
  hora de lectura. No infiere detección a partir de señales.
- /lab/status devuelve una evaluación defensiva separada del resultado del
  ejecutor. El resultado móvil usa esa evaluación y distingue duración de
  ejecución y tiempo de alerta a regla verificada.
- La pantalla del expositor y el celular muestran ejecución, sensor, detección,
  mitigación y hora de comprobación. Un DROP activo al comprobar, un bloqueo
  registrado y una regla retirada se distinguen sin afirmar recuperación.
- La ficha r3sweep se identifica como ilustrativa. Su fuente anterior documenta
  escaneo_puertos hacia H5 y no respalda el resultado de barrido que se atribuía.
- Al seguir un turno real de R3, el expositor selecciona el módulo R3.

Validación final de esta revisión
- Orkestra ejecutó 78 pruebas, con 77 correctas y una omitida en Windows.
- Chrome comprobó resultados negativos y positivos con datos locales, panel R3,
  etiquetado ilustrativo y anchos móviles de 320 y 390 px.
- El lector actualizado pudo consultar en modo de lectura el sensor, colector,
  bitácora, parámetros de R3 y SW2/SW3 reales.
- No se ejecutó una prueba nueva ni se cambió el generador, las firmas o las
  reglas de acceso. El barrido real sigue sin validación completa de mitigación.
- El panel abierto sigue reportando orkestra-sala-6. El reinicio anterior fue
  rechazado por la revisión automática; no se intentó eludir ese bloqueo.

### Verificación de En equipo de R3

Se añadió [DIAGNOSTICO_R3_EN_EQUIPO.md](DIAGNOSTICO_R3_EN_EQUIPO.md).
La bitácora real contiene 20 incidentes coordinados y 52 decisiones. El último
consultado es del 11 de diciembre de 2026 a las 16:04:23 de Lima, con decisiones
del mismo incidente para H2 y H3 hacia APP/Portal y una regla verificada para cada
uno en SW2, puertos 4 y 5. Ambas figuran instaladas y retiradas. Sus tiempos de
alerta a verificación fueron 0,165 s y 0,290 s. Son resultados históricos.

La configuración actual está en enforce, con fanin activo y alert_only=false.
Los servicios de lectura estaban disponibles y no había DROP activos de R3 para
H2/H3 en la consulta. No se ejecutó un ensayo coordinado nuevo desde los celulares.

Se corrigió localmente la verificación para exigir un incidente común de H2/H3
hacia el Portal, sin mezclar incidentes independientes. La reproducción de
r3group ahora dibuja APP como destino en lugar de H5. El mapa en vivo agrupa solo
los participantes y el destino del incidente seleccionado y comprueba si alguno
conserva un DROP activo.

Orkestra ejecutó 82 pruebas, con 81 correctas y una omitida. Se comprobaron la
unión de dos participantes, un solo turno reclamable y un resultado compartido.
Chrome comprobó dos vistas móviles, el mapa de H2/H3 hacia APP y la reproducción,
todo con datos locales de prueba. Los cambios siguen sin commit/push y el runner
abierto continúa en versión 6, pendiente de cargar las correcciones.

### Indicador de modo desincronizado al reabrir la sala

En la revisión de las 01:50 de Lima, la pestaña real del usuario mostraba
«Resultado registrado · En equipo · Evidencia del 8 de diciembre de 2026».
El panel reportaba dos participantes y un turno terminado, con live=true, pero
el último resultado del ejecutor seguía siendo r3_sweep a las 00:57:58. No había
un incidente coordinado nuevo. Esa ronda fue una reproducción de evidencia.

Se encontró un estado duplicado. Manager._status reemplazaba el indicador live
de Room por un indicador del Manager que sobrevivía al cierre de la sala.
Una sala nueva nacía en reproducción y el panel podía conservar el indicador real.

Se corrigió localmente ese indicador. El panel toma ahora el estado de la sala
activa y devuelve live=false cuando está cerrada. El control de modo requiere
una sala abierta, sin guardar una selección latente para otra sala. Reabrir
conserva el valor inicial de reproducción de Room y lo informa correctamente.
No se añadió activación automática de pruebas reales.

La versión local pasó a orkestra-sala-8. Se ejecutaron 84 pruebas, con 83 correctas
y una omitida en Windows, incluyendo cierre, reapertura y coincidencia del modo
entre panel y sala. El proceso abierto seguía en versión 6 y todavía necesita
cargar los cambios. El reinicio automático anterior fue rechazado; no se repitió
ni se ejecutó otra prueba del VNRT. No se hizo commit ni push.

### En equipo ya tiene un ensayo real nuevo confirmado

El usuario reinició el runner y se comprobó orkestra-sala-8. Una primera ronda
estaba en reproducción y se comprobó el avance de la preparación al resultado
desde el control del expositor, sin generar tráfico de ensayo.

Después el usuario realizó un ensayo real. Se verificó r3_group del 15 de
diciembre de 2026, de 02:08:57 a 02:09:35 de Lima. R3 creó el incidente
r3-b878639cf32e5614d3e65c5d a las 02:09:23 para H2/H3 hacia APP/Portal.
Ambas reglas DROP se verificaron en SW2, puertos 4 y 5. La latencia de alerta
a regla fue de 0,250 s para H2 y 0,525 s para H3. El plazo fue de 60 segundos
y las reglas ya figuraban retiradas en la consulta posterior.

La evidencia está en orkestra/evidencias/r3_en_equipo_20261215_020923.json y se
actualizó DIAGNOSTICO_R3_EN_EQUIPO.md. No se generó tráfico adicional durante
la revisión. No se comprobó la recuperación del servicio ni los contadores
históricos de paquetes descartados. No se hizo commit ni push.
