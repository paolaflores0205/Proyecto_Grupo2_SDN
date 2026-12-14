# Prueba R5 desde el teléfono real

La entrada web nativa ya identifica el teléfono como `203.0.113.70` en sw5/3. Portal y LMS usan HTTPS: el IDS no puede leer sus URI cifradas. Para probar la cadena real de detección se añade un camino HTTP acotado al servidor de ensayo existente de H5 (`192.168.10.101:8080`). El navegador del teléfono envía un marcador inocuo; Suricata lo detecta y genera una alerta, el colector la envía por mTLS a R5 y R5 instala el DROP de la identidad .70. No se envían eventos inventados a `/r5/events` ni se escribe en eve.json.

## Preparación

`Activar-R5-Celular.cmd` ejecuta dos cambios con sudo y después abre una entrada local de ensayo durante 15 minutos. Introduce las claves únicamente en la terminal SSH, nunca en el navegador ni en el chat. Los archivos ya deben estar copiados a `/home/ubuntu/g2-exterior-real-20261213` de gateway y sensor.

- Gateway: añade a la tabla propia `g2_expo_native` la traducción local `192.168.0.1:65104` a H5:8080; conserva SNAT .70 y las cuatro entradas HTTPS. No modifica las tablas del laboratorio ni sus reglas de gestión. Valida nftables antes de aplicar el lote.
- Sensor: crea `/etc/suricata/rules/g2-r5-celular.rules` con SID 1000070, origen .70, destino H5:8080 y URI exacta `/g2-r5-phone`, prioridad de alerta 1. Añade una referencia a la lista de reglas de Suricata principal. Valida la configuración completa y solicita recarga de reglas mediante SIGUSR2; no reinicia Suricata ni R5. Guarda respaldos bajo `/var/backups/sdn-r5-celular`.
- Controlador: instala permisos bidireccionales propios `g2-r5-phone-`, prioridad 2600, con vencimiento máximo de 15 minutos. La ruta ARP y el retorno /32 ya están instalados por el acceso nativo. Los DROP de R5 tienen prioridad 32000 y prevalecen.
- Laptop: abre `http://192.168.137.1:9080/` y un túnel separado hacia el puerto 65104. La página sólo admite al teléfono indicado, y sólo reenvía GET/HEAD de dos rutas fijas; el marcador se envía únicamente al pulsar su botón. Las solicitudes del botón omiten credenciales y caché. No utilizar esta entrada HTTP para contraseñas.

El activador del ensayo actual reserva el acceso a `192.168.137.182`. Si cambia la IP, ejecuta `py -3 -B r5_celular.py preparar --client-ip <IP del teléfono>`. No hay que cerrar ni reiniciar el transporte HTTPS existente; la sesión del Portal puede conservarse durante el bloqueo y su recuperación.

## Secuencia

1. Confirmar que Portal/LMS abren desde el teléfono y R5 no muestra bloqueos para .70.
2. Abrir `http://192.168.137.1:9080/` desde ese mismo teléfono, conectado al hotspot.
3. Pulsar **Comprobar conexión normal**: debe mostrar HTTP 200 de H5 por el recorrido exterior real.
4. Pulsar una vez **Ejecutar prueba de detección**. La primera respuesta puede alcanzar a llegar antes de instalarse el DROP.
5. Verificar en Suricata la alerta SID 1000070 con origen .70; en R5 el incidente BLOCK y sus reglas; en sw5 los DROP y sus contadores. En Orkestra, seleccionar R5 en modo en vivo, sin elegir Repetir evidencia.
6. Comprobar con peticiones nuevas que Portal/LMS y la comprobación normal dejan de responder desde el teléfono. La página inicial del ensayo se sirve localmente y puede seguir abriendo; eso no significa que el acceso a la SDN siga permitido.
7. Esperar el vencimiento real de 60 segundos de la política de exposición, sin desbloquear manualmente, y comprobar el retiro del DROP y HTTP 200 de nuevo. El supervisor del stand no retira bloqueos de R5.

`py -3 -B r5_celular.py estado` consulta salud, bloqueos e incidentes de .70 de las últimas dos horas. La misma IP aparece en evidencia histórica de noviembre; ese historial no demuestra una detección nueva del teléfono. Los permisos del ensayo se retiran al cerrar normalmente la ventana; si termina abruptamente, vencen por hard_timeout. `py -3 -B r5_celular.py retirar` elimina únicamente el prefijo de permisos de esta prueba. No desbloquea R5 ni elimina sus incidentes.

La firma representa una condición de laboratorio elegida explícitamente, no un ataque real ni una detección genérica de cualquier actividad peligrosa. Permite probar tráfico real del teléfono → Suricata → R5 → Floodlight → sw5 → interrupción → recuperación automática.

## Estado de validación

R5 está activo, con cinco switches y sw5 conectado. La política real consultada establece 60 segundos, máximo 60 y escalamiento 1. Ya se aplicaron la entrada NAT y la firma del sensor. Se confirmaron las seis reglas del recorrido HTTP y HTTP 200 a `/g2-normal`. El registro del puente identifica una petición normal del teléfono .182 seguida por el marcador; el EVE contiene la alerta SID 1000070 y R5 registró BLOCK con instalación de dos reglas y duración de 60 segundos. Un HTTP 200 normal vuelve a aparecer unos 62 segundos después de esa alerta. Las lecturas posteriores de R5 y sw5 no muestran bloqueos activos. Falta observar sus contadores DROP durante un bloqueo desde la nueva vista de Orkestra y comprobar por separado Portal/LMS.

Se corrigió la codificación del programa enviado desde Windows a Python en Linux: ahora se declara UTF-8 explícitamente. La verificación del ensayo comprueba su plazo de 900 segundos por separado de los permisos del Portal, cuyo límite sigue siendo 30 segundos. Las ocho pruebas locales incluyen ambos casos y pasan.
