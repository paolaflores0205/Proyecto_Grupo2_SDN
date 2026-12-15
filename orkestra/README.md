# Orkestra Net para la exposición

Abre **Ver-Orkestra-Lab.cmd** en esta carpeta y deja abierta la ventana del panel. Necesitas Windows y Python 3.10 o posterior con el lanzador `py`. El botón **Celulares** aparece en la parte superior del panel, incluso sin VPN. Abrir `lab.html` con doble clic solo permite la demostración de escritorio.

Para la sesión del stand con recuperación de procesos y acceso exterior nativo, utiliza `../stand/Iniciar-Stand.cmd` en lugar de los lanzadores independientes. Supervisa el panel en el puerto 58605 y los dos transportes; consulta `../stand/README.md`. Se dejaron accesos a Iniciar, Estado y Detener en el Escritorio de la laptop del ensayo.

## Probar desde casa con un celular

1. En tu laptop abre **Configuración → Red e Internet → Zona con cobertura inalámbrica móvil**. Actívala y revisa el nombre de la red Wi-Fi que comparte la laptop.
2. Conecta el celular al Wi-Fi que acaba de crear la laptop. El teléfono no necesita la VPN. La laptop puede mantenerla para recibir las lecturas del laboratorio.
3. En el panel elige **Celulares → Usar mi hotspot**. Pulsa el QR para ampliarlo. Si Windows apagó la zona móvil, vuelve a activarla y repite este paso.
4. Escanea el QR con el celular. Escribe las cuatro cifras de la pantalla y pulsa **Entrar a la sala**. El código cambia cada dos minutos. Quienes ya entraron conservan su turno.
5. Elige un reto y mira el mapa. Al finalizar, el celular muestra el resultado y la pantalla recupera el modo anterior. En **Ver el historial del VNRT** puedes consultar el recuento de medidas de los registros disponibles.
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

Para actualizar varias laptops: terminar los turnos y apagar las salas, actualizar la copia de Orkestra que **se ejecuta en cada laptop** y reiniciar su panel. Compartir el código en H3 no reemplaza los procesos Windows que ya están en marcha. Todas las instancias deben actualizarse: las versiones antiguas no conocen la reserva distribuida. El estado del panel actualizado informa `orkestra-sala-6`; no se requiere sudo, otro servicio ni cambios de interfaces, rutas o reglas SDN. Los indicadores de la sala ya no presentan una cuenta local de puestos como si fuera disponibilidad global.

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
| R4 · Consulta real | Portal como referencia, Aula virtual (H5) y Notas (H4). Se muestran respuesta HTTPS, tiempo de consulta y estado R4 cuando hay datos. |
| R5 · Desde Internet | Registro de instalación en el perímetro. La vigencia era de 300 s. |

Los bloqueos nuevos de hosts de R3, R4 y R5 duran **60 segundos** en el perfil de exposición y en el simulador de escritorio, incluso si el equipo reincide. El límite de velocidad de R4 se gestiona por separado.

### Motor adaptativo durante los turnos R4

Al elegir Aula virtual o Notas se abre un panel junto a la topología. El indicador 0–100 y la recomendación corresponden a todo H5 o H4. La fila inferior muestra el par cliente–servidor, el rol y la medida activa. El texto SW2 indica si se observó una regla explícita coincidente. Los contadores del mapa incluyen otras sesiones. Portal se presenta como control de conectividad.

La laptop usa una lectura SSH compartida de los campos del motor en app, con la misma ruta del túnel de telemetría. Las muestras detalladas caducan a los 12 segundos. Si esa lectura falla se muestran los campos disponibles de la API. La ausencia de datos se indica con un guion. La vista no calcula puntajes ni instala medidas. Los relojes de eventos se comparan con la referencia de la API del VNRT.

Los celulares usan el navegador remoto del VNRT incluso en **Ensayar aquí**. En **Ataques internos → R4**, elige Portal, Aula virtual o Notas. Para probar recursos protegidos, primero reserva un equipo e inicia sesión con el rol correspondiente. El reto conserva esa reserva. Sin equipo propio se reserva uno temporal sin sesión, se verifica su estado y se libera al terminar. R2 puede denegar acceso. La consulta usa el transporte existente del laboratorio sin verificar certificados TLS. El tiempo registrado por la VM incluye redirecciones y, para el portal, la hoja de estilos. Excluye la reserva y el transporte SSH.

La lectura de SW2 corresponde al tráfico total de la interfaz. El estado de R4 proviene del último informe para ese origen y servicio. Las muestras caducan a los 20 segundos. Un timeout no acredita un bloqueo. No se fuerza METER ni DROP. Los cinco ejemplos anteriores quedan disponibles en la repetición de escritorio.

La sala admite hasta tres rondas R4 simultáneas por laptop. R3 y R5 requieren un turno exclusivo. El primero de la cola conserva la prioridad aunque quede un espacio libre. Varias personas pueden elegir el mismo reto y esperar por orden de llegada. Cada celular ve su número, su puesto y el tiempo estimado. Puede cancelar mientras espera. Al llegar su turno se libera la reserva si algún participante lleva más de 45 segundos sin consultar la sala. En el hotspot cada visitante puede volver a elegir a los 24 segundos del inicio de su ronda. El ensayo local permite varias pestañas sin esa espera. El turno R4 dura al menos 21 segundos y se prolonga si la reserva, la consulta o la liberación tardan más. La espera es orientativa y depende de la disponibilidad de H1, H2 y H3.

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

En Ataques internos, debajo de las tres consultas reales, los casos R4-V01 a R4-V05 presentan los resultados de la tabla 9.9 del informe final (9 de diciembre). Cada secuencia resume tres momentos con tiempos ilustrativos. No reproduce una captura de paquetes ni ejecuta tráfico. Las cifras de riesgo y latencia corresponden al ensayo documentado. Cada turno ocupa un cupo de la misma cola y no reserva una VM.
