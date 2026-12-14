# Sesión del stand

Activa el hotspot de Windows, conecta la laptop a la alimentación y conserva el acceso SSH al VNRT. Abre `Iniciar-Stand.cmd`: inicia en segundo plano el túnel de lecturas, el transporte del celular y el panel de esta carpeta. Orkestra utiliza `http://127.0.0.1:58605/`; el teléfono conectado al hotspot utiliza `https://192.168.137.1:8443/`. La configuración del laboratorio ya debe estar instalada. Este arranque no ejecuta los instaladores ni pide sudo.

El supervisor reinicia sus procesos si terminan. Los dos transportes, además, intentan recuperar sus conexiones SSH. Cada programa se agrupa con sus procesos hijos usando Windows Job Objects, de modo que al reemplazar un proceso se retiren también sus SSH anteriores y no queden puertos ocupados. No se cierran programas ajenos: si ya existen otras entradas en estos mismos puertos, el arranque informa el conflicto. No ejecutes los lanzadores independientes a la vez que esta sesión.

Mientras la sesión está activa solicita a Windows evitar la suspensión por inactividad. La solicitud se libera al terminar y no cambia el plan de energía. No impide una suspensión manual ni cerrar la tapa. Mantén la laptop abierta y conectada al cargador. El supervisor necesita seguir ejecutándose; no es un servicio instalado ni arranca al iniciar Windows.

`Estado-Stand.cmd` muestra el estado de los procesos y si llegan lecturas recientes. `Detener-Stand.cmd` solicita cerrar todos los procesos gestionados y liberar la solicitud de energía. Los registros y el estado se guardan en `%TEMP%\sdn-stand`. La sala móvil de Orkestra se vuelve a activar desde el panel si éste se reinicia. Una recuperación del transporte exterior cierra la sesión exterior previa y exige iniciar sesión otra vez.

La supervisión atiende salidas de procesos y no reinicia servicios del VNRT ni retira bloqueos de R5. La falta de una respuesta HTTP o de una lectura no se interpreta automáticamente como un proceso muerto: un bloqueo real, un laboratorio apagado, la falta de conectividad o un hotspot desactivado requieren resolver su causa. Una caída de Internet/VPN no se puede reparar desde este programa; el simulador y la evidencia siguen disponibles cuando el panel está activo.

Antes de exponer, confirma en Orkestra «En vivo» y los cinco switches; abre el Portal desde el teléfono, prueba una cuenta y su recurso, cierra sesión y comprueba la revocación. Este arranque no amplía el límite de un teléfono del ensayo exterior.

Pruebas: `py -3 -B -m unittest -v test_stand`. Incluyen reinicio tras caída de Python, espera entre reintentos, cierre real de un proceso con su descendiente y liberación de la solicitud de energía. Las pruebas de conexión física del teléfono, roles y R5 se comprueban por separado.

Validación en la laptop del ensayo: pasaron las cuatro pruebas del supervisor y las 29 de Orkestra. Se finalizaron de forma controlada los tres procesos gestionados y se observó su reemplazo automático, con nuevas lecturas del VNRT y HTTP 200 del Portal por el túnel. También se comprobó el cierre de la sesión: dejó los puertos de la sesión libres y retiró su solicitud de energía; posteriormente se volvió a iniciar. Estos resultados no garantizan conectividad si se corta la red, se suspende manualmente el equipo o se apaga el laboratorio.

Referencias de Windows: [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) y [SetThreadExecutionState](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate).
