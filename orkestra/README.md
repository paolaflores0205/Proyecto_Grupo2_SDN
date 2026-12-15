# Orkestra Net para la exposición

Abre **Ver-Orkestra-Lab.cmd** en esta carpeta y deja abierta la ventana del panel. Necesitas Windows y Python 3.10 o posterior con el lanzador `py`. El botón **Celulares** aparece en la parte superior del panel, incluso sin VPN. Abrir `lab.html` con doble clic solo permite la demostración de escritorio.

Para la sesión del stand con recuperación de procesos y acceso exterior nativo, utiliza `../stand/Iniciar-Stand.cmd` en lugar de los lanzadores independientes. Supervisa el panel en el puerto 58605 y los dos transportes; consulta `../stand/README.md`. Se dejaron accesos a Iniciar, Estado y Detener en el Escritorio de la laptop del ensayo.

## Probar desde casa con un celular

1. En tu laptop abre **Configuración → Red e Internet → Zona con cobertura inalámbrica móvil**. Actívala y revisa el nombre de la red Wi-Fi que comparte la laptop.
2. Conecta el celular al Wi-Fi que acaba de crear la laptop. El teléfono no necesita la VPN. La laptop puede mantenerla para recibir las lecturas del laboratorio.
3. En el panel elige **Celulares → Usar mi hotspot**. Pulsa el QR para ampliarlo. Si Windows apagó la zona móvil, vuelve a activarla y repite este paso.
4. Escanea el QR con el celular. Escribe las cuatro cifras de la pantalla y pulsa **Entrar a la sala**. El código cambia cada dos minutos. Quienes ya entraron conservan su turno.
5. Elige una reproducción. El expositor controla el avance desde la laptop. El celular conserva el resultado al cerrar el turno y el panel recupera la vista anterior cuando ya no quedan turnos activos. En **Ver el historial del VNRT** puedes consultar el recuento de medidas de los registros disponibles.
6. Pulsa **Apagar sala** para desconectar a los visitantes y borrar los turnos. La zona móvil de Windows se maneja por separado.

## Ensayar solo en la laptop

Elige **Celulares → Ensayar aquí → Abrir celular de prueba**. Repite el último clic para obtener un segundo participante. En cada pestaña ingresa el código del panel. Selecciona **En equipo** en ambas con menos de 25 segundos de diferencia. Deberás ver un solo turno de R3 en el mapa y el mismo resultado en ambas pestañas.

Para pasar al teléfono físico, pulsa **Apagar sala** y luego **Celulares → Usar mi hotspot**. La dirección que empieza por `127.0.0.1` funciona únicamente en la laptop.

## Servicios reales del campus desde el celular

Después de ingresar el código, pulsa **Usar un equipo**. La laptop reserva H1, H2 o H3 para ese visitante y obtiene las páginas mediante SSH desde la IP de datos del host. El celular solo necesita el Wi-Fi del stand; la laptop necesita acceso al VNRT y sus llaves SSH habituales. El navegador real también está disponible en **Ensayar aquí** y requiere esa misma conexión al laboratorio.

1. Pulsa **Portal** para ver la página recibida desde tu host.
2. En el formulario **Iniciar sesión en el Portal**, situado encima de la página blanca, escribe la cuenta de prueba del stand e inicia sesión. Los campos permanecen visibles durante el turno. La contraseña se envía al proceso SSH por su entrada estándar y se borra del campo del teléfono al terminar la solicitud. No uses cuentas personales: el tramo celular–laptop usa HTTP local.
3. Pulsa **LMS**, **Notas** o **Sistema administrativo**, o utiliza los enlaces del panel del Portal. La petición sale de ese mismo host y está sujeta a R1/R2 y al rol de la cuenta. Un timeout por sí solo no confirma un bloqueo: también puede fallar la conexión o el servicio.
4. Usa **Cerrar sesión del Portal** para comprobar el acceso posterior, o **Terminar mi turno** para cerrar la sesión y liberar el host.

Funcionan las pestañas internas del LMS, Notas y Sistema administrativo, los desplegables de actividades y los enlaces del Portal a esos servicios. Puedes iniciar o cerrar sesión tanto desde los controles superiores como desde los formularios del Portal incrustado. El código del navegador conecta esas acciones con la sesión del host reservado; los scripts originales de las páginas no se ejecutan. Las plataformas son demostraciones con datos de lectura y destinos fijos.

El formulario incrustado muestra un aviso si faltan campos, mientras inicia sesión o si falla la conexión. Su código de interacción se ejecuta dentro de una página aislada y comunica sólo acciones permitidas al navegador móvil; no depende del acceso al documento del iframe desde la página superior.

La matriz del proyecto permite LMS al estudiante; LMS y Notas al docente; Sistema administrativo al administrativo; y sólo Portal al visitante. Los botones no conceden permisos: la red aplica la política vigente del VNRT. No se expone la consola DTI.

Hay tres puestos simultáneos, con turnos máximos de cinco minutos y cierre tras 90 segundos sin una acción de navegación. Usar pestañas o desplegables cuenta como actividad local y no genera consultas SSH. Consultar el estado automáticamente no prolonga el turno. Al apagar la sala se cancelan los turnos y se intenta cerrar sus sesiones. Si falla la conexión, el host queda retenido y se reintenta la limpieza antes de prestarlo a otra persona. Conserva el panel abierto durante ese cierre.

Los tres puestos se comparten entre **todas las laptops que ejecuten esta versión**. La reserva se comprueba bajo el mismo bloqueo de archivo en cada host del VNRT antes de preparar su sesión. Una segunda sala que encuentre H1 ocupado prueba H2 y H3; cuando los tres están ocupados devuelve un aviso para esperar. El navegador del expositor también reserva el host durante su solicitud. Una limpieza tardía con una reserva antigua no cierra la sesión de otro visitante.

Mientras el turno sigue activo, el proceso renueva cada 20 segundos un registro pequeño mediante SSH, sin consultar las páginas del campus. Los gestos locales y el sondeo de estado conservan su comportamiento anterior; no amplían el máximo de cinco minutos ni evitan el cierre local por 90 segundos de inactividad. Si desaparece una laptop, su reserva remota caduca 90 segundos después de su última renovación. Antes de volver a prestar el host se comprueba el cierre de la sesión anterior. La recuperación de un registro del programa antiguo respeta sus cinco minutos máximos.

Para actualizar varias laptops: terminar los turnos y apagar las salas, actualizar la copia de Orkestra que **se ejecuta en cada laptop** y reiniciar su panel. Compartir el código en H3 no reemplaza los procesos Windows que ya están en marcha. Todas las instancias deben actualizarse: las versiones antiguas no conocen la reserva distribuida. El estado del panel actualizado informa `orkestra-sala-10`; no se requiere sudo, otro servicio ni cambios de interfaces, rutas o reglas SDN. Los indicadores de la sala ya no presentan una cuenta local de puestos como si fuera disponibilidad global.

El navegador de la laptop rechaza el uso de un host reservado por un celular. Antes de prestar un host se cierra cualquier sesión previa de estos navegadores que conserve su cookie y se comprueba que LMS, Notas y Sistema administrativo dejen de responder desde ese host. Si el programa terminó de forma abrupta, el siguiente préstamo intenta recuperar y cerrar la sesión pendiente. Evita utilizar esos hosts simultáneamente desde otras herramientas: la SDN identifica al host, y no al teléfono. Las cookies del navegador móvil quedan en un directorio privado temporal de cada host.

Para la primera prueba, entra sin sesión y comprueba el LMS; luego entra con una cuenta de estudiante o docente, recarga LMS y termina el turno. Comprueba finalmente que otro visitante reciba el host sin la sesión anterior. Si los tres puestos están ocupados o cerrándose, la página pide esperar y volver a solicitar un equipo.

## Qué se muestra

En **R5 · Perímetro**, con el panel **En vivo**, aparece **Suricata → R5 → SW5**. Permite observar el celular (.70), el exterior de ensayo (.2) o todo el perímetro. Presenta alertas reales del EVE principal (firma, SID, severidad, par IP y hora), decisiones LOG/WATCH/BLOCK de R5 y DROP de prioridad 32000 observados en sw5, con paquetes y cuenta atrás del plazo informado por R5. Sólo marca un bloqueo confirmado cuando están vigentes el registro de R5 y ambos DROP de entrada/salida; si falta una fuente o caduca su lectura, muestra estado sin confirmar. Después de haber observado el bloqueo, muestra su retiro cuando R5 y sw5 vuelven a informar ausencia de bloqueo. La navegación se comprueba por separado desde el teléfono.

El lector `r5_live.py` usa SSH por clave a app y Suricata, sin sudo, en paralelo y sólo mientras hay un espectador en esa pestaña. Lee como máximo los últimos 8 MiB del EVE, filtra el perímetro y conserva hasta cien alertas recientes durante quince minutos. Se necesita permiso de lectura del EVE para el usuario SSH del sensor. El endpoint `/api/r5` pertenece al panel local del expositor y no se añade a la sala pública. Sólo expone los campos necesarios, no payloads, cookies ni credenciales. El panel no genera tráfico de ensayo, no envía eventos a R5 y no instala ni retira reglas. En Simulador y Repetir evidencia esta vista real se oculta.

Validación de esta vista: 38 pruebas de Orkestra, incluidas proyecciones de alertas, caducidad de datos, requisitos para confirmar DROP, escape de texto y acceso sólo por el host local. Se comprobaron lecturas reales de las tres fuentes y alertas SID 1000070 del ensayo del teléfono. Las pruebas de interfaz con Node son opcionales para ejecutar el programa, que usa sólo Python estándar en la laptop.

| Opción | Qué comprobar |
| --- | --- |
| R3 · Exploración interna | Registro de bloqueo y recuperación. El tiempo corresponde a la alerta y la verificación de la regla. |
| R3 · En equipo | Dos participantes comparten el registro de una campaña. Se muestra la mediana y se informa de los fallos del portal. |
| R4 sobrecarga | Cinco reproducciones de sobrecarga, bloqueo, identidad, alertas de aplicación y recuperación. |
| R5 · Desde Internet | Registro de instalación en el perímetro. La vigencia era de 300 s. |

Los bloqueos nuevos de hosts de R3, R4 y R5 duran **60 segundos** en el perfil de exposición y en el simulador de escritorio, incluso si el equipo reincide. El límite de velocidad de R4 se gestiona por separado.

### Turnos de R4 sobrecarga

La sala admite hasta tres rondas R4 simultáneas por laptop. R3 y R5 requieren un turno exclusivo. El primero de la cola conserva la prioridad aunque quede un espacio libre. Varias personas pueden elegir el mismo reto y esperar por orden de llegada. Cada celular ve su número y su puesto y puede cancelar mientras espera. La duración de la explicación depende del expositor, así que la sala guiada omite las estimaciones de espera. Al llegar su turno se libera la reserva si algún participante lleva más de 45 segundos sin consultar la sala. En el hotspot cada visitante puede volver a elegir a los 24 segundos del inicio de su ronda. El ensayo local permite varias pestañas sin esa espera. Al terminar la espera mínima también debe haberse cerrado el turno anterior.

Los cinco casos de R4 reproducen registros del 9 de diciembre de 2026. Las reproducciones empiezan al llegar su turno. Cada paso dura nueve segundos. **Pausar explicación** y **Siguiente paso** afectan solo al turno seleccionado. El resultado queda disponible en el celular y el siguiente visitante recibe el puesto automáticamente. Las gráficas de estos cinco casos muestran datos históricos y no generan tráfico nuevo.

Los indicadores de switches y el historial provienen del túnel del laboratorio y caducan tras 20 segundos sin muestras recientes. El historial puede incluir medidas ya vencidas. Sin conexión al VNRT, los retos siguen disponibles.

`Ver-Orkestra-Lab.cmd` inicia, cuando hace falta, `tunel_vnrt.py` en segundo plano para mantener el reenvío local `127.0.0.1:8765` hacia el servicio de lecturas de app por SSH a través del gateway. El supervisor reintenta si termina SSH y evita instancias duplicadas mediante un bloqueo de archivo de Windows. Su registro queda en `%TEMP%\orkestra-tunel-vnrt.log`. Requiere el acceso SSH por clave y las claves de host verificadas del gateway y app. Este túnel es independiente de `exterior-real/wifi_exterior.py`, utilizado para el acceso web nativo del celular.

Mientras está solicitado el modo en vivo, el panel vuelve a consultar aunque falten muestras y regresa al estado en vivo cuando recibe tasas recientes. Elegir manualmente Simulador o Repetir evidencia cancela ese intento. El servicio remoto sólo toma muestras mientras hay consultas, por lo que al recuperar el túnel puede necesitar varias lecturas antes de presentar tasas.

## Si no abre

- **Falta Celulares.** Comprueba que abriste el archivo de esta carpeta. El panel local usa el puerto 8766 o el 8768 si ya estaba abierta la versión anterior.
- **Falta el QR.** La sala para visitantes se abre únicamente en la interfaz virtual de la zona móvil de Windows, con dirección privada terminada en `.1` y prefijo `/24`. El QR para la dirección habitual viene incluido. Si otro equipo usa una dirección distinta, puedes escribir la URL que indica la pantalla o instalar el generador local con `py -3 -m pip install --user segno==1.6.6` y reiniciar el panel.
- **El teléfono no carga la página.** Verifica que siga conectado al Wi-Fi de la laptop y que el enlace coincida con el anunciado en el panel, incluido el puerto 8767 y la ruta `/movil`. Si la red impide la conexión, puedes usar **Ensayar aquí**.
- **Se cerró la sala.** El servidor se detiene si deja de detectar el hotspot o si pasan tres minutos sin que el panel de la laptop consulte la sala. Vuelve a abrirla desde el panel.

El puerto de visitantes entrega la sala y un navegador limitado a Portal, LMS, Notas y Sistema administrativo, autenticado con el código y una sesión vinculada al dispositivo. Los destinos se fijan en el servidor. Los controles del expositor y el navegador de escritorio permanecen en la laptop. Las rondas de evidencia y el navegador real tienen turnos independientes.

Las pruebas automáticas funcionan sin VPN. En esta carpeta ejecuta `py -3 -B -m unittest -v test_sala_movil test_navegador_movil test_reservas_compartidas`. Incluyen dos salas independientes, carreras de asignación, capacidad total de tres, limpieza de un turno antiguo, renovación sin extender el máximo y protección del navegador del expositor. En Linux se comprueba además el bloqueo de una reserva entre dos procesos separados. El transporte del laboratorio se sustituye por respuestas locales durante estas pruebas; no verifican el VPN ni el teléfono físico.

`py -3 -B -m unittest -v test_tunel_vnrt` comprueba el reintento tras desconexión, la limpieza al detener manualmente y el error cuando falta SSH, sin abrir conexiones al laboratorio.

### Casos históricos de R4 desde el celular

En **Seguridad interna → R4 → Cinco casos históricos de sobrecarga**, los casos R4-V01 a R4-V05 presentan los resultados de la tabla 9.9 del informe final (9 de diciembre). Cada secuencia resume tres momentos con tiempos ilustrativos. No reproduce una captura de paquetes ni ejecuta tráfico. Las cifras de riesgo y latencia corresponden al ensayo documentado. Cada turno ocupa un cupo de la misma cola y no reserva una VM.


## Consultas reales de R4 desde el celular

La versión 10 añadió cuatro botones en **Seguridad interna → R4**. Permiten consultar LMS en H5 o Notas en H4, una vez o mediante tres lecturas separadas dos segundos. Cada petición lee hasta 64 KiB de contenido. Las tres lecturas suman como máximo 192 KiB, con un plazo de doce segundos para iniciar peticiones o continuar lecturas y dos segundos de espera por operación de red. Los destinos y los límites están fijados en el programa.

En la versión 11, la consulta empieza al solicitarla desde el celular y llegar su turno. No espera confirmación del expositor. Se reutilizan el host y la sesión del navegador del visitante, conservando su rol. Si no tiene uno, se busca un host libre con una reserva temporal que se libera al finalizar. Esa reserva no autentica al visitante en el Portal. Si su rol no permite acceder al servicio, la consulta puede quedar sin respuesta. Para verificar acceso autorizado, el visitante puede iniciar sesión con su cuenta de demostración desde el navegador del campus antes de solicitar la consulta R4.

El panel sigue los caudales de los puertos del VNRT y resalta el origen y el destino del turno seleccionado. El celular y la laptop muestran el riesgo del servicio, la recomendación del motor, las medidas reportadas por R4, las reglas observadas en SW2, los eventos del mismo par y los códigos HTTP y bytes leídos. La visualización no atribuye todo el caudal del servidor a un visitante. Un timeout y un código HTTP no demuestran por sí solos una mitigación. Para indicar una regla observada se exigen lecturas recientes de la medida de R4 y de la regla compatible del mismo par en SW2, tabla 0 y prioridades 1550 para METER o 1600 para DROP, según la configuración de este proyecto. Si cambia esa configuración, debe revisarse la comprobación.

Las consultas pequeñas pueden completarse sin activar una medida. La interfaz informa ese estado. No se generan ráfagas de saturación ni se insertan alertas en Suricata. Los cinco casos de sobrecarga de Matthew se conservan como reproducciones históricas en un desplegable.

Hay un máximo de tres turnos de R4 por sala y se respetan las reservas compartidas de H1/H2/H3 entre laptops. El resultado conserva su hora de comprobación en el celular y el turno se libera al finalizar. Las lecturas antiguas se muestran sin confirmar. Al apagar la sala, una consulta en ejecución termina dentro de sus límites y se intenta liberar su reserva temporal.

El archivo `test_r4_probe.py` comprueba los límites HTTP, la conservación de sesiones, la preparación sin tráfico, los turnos paralelos y el contraste defensivo con fuentes caducadas o de otro par. Las pruebas usan transporte sustituido. La comprobación del teléfono físico depende del hotspot y de la sesión del laboratorio.

En la comprobación real del 15 de diciembre, el transporte ejecutó una consulta desde H2 a H5. La consulta agotó su espera de dos segundos sin respuesta HTTP. No había sesión autenticada y R4 reportó riesgo cero, sin medidas activas. Esto comprueba el transporte y la presentación del resultado sin confirmar detección ni mitigación. La evidencia se conserva en `evidencias/r4_consulta_acotada_20261215T140632Z.json`.

El reinicio automático del runner fue rechazado por la revisión de aprobación con el motivo `blocked by policy`. Al terminar esta implementación seguía activo el proceso de versión 8 en el puerto 8766. El código de versión 10 está probado en los archivos, pendiente de cargarlo. Los botones nuevos se deshabilitan y explican esa diferencia cuando una página actualizada consulta un backend antiguo.


## Inicio de consultas y reproducciones en la versión 11

Las consultas pequeñas de R4 y las reproducciones de R3, R4 y R5 empiezan al llegar su turno, sin aprobación adicional del expositor. Los resultados se conservan en el celular y liberan el turno automáticamente. Se mantiene el ritmo de nueve segundos por paso de reproducción y los controles opcionales de pausa y avance. El panel actualizado también aplica este flujo a las consultas y reproducciones de un backend de versión 10 que siga abierto, sin reiniciarlo. Los lanzadores de ataques reales de R3 conservan su control de inicio actual.
