# Portal nativo por el Wi-Fi, entrando por sw5

Este paquete prepara una entrada distinta a la sala de Orkestra. El teléfono abre un sitio HTTPS normal, conserva sus cookies y utiliza los formularios, enlaces, pestañas y scripts reales del Portal. No hay iframe ni solicitudes originadas desde H1/H2/H3.

El transporte es: teléfono → hotspot → retransmisión TCP en la laptop → túnel al gateway → NAT de la conexión → interfaz de datos de gw → sw5 → Portal o recurso. Se conservan los bytes de TLS entre navegador y servidor; la laptop no lee contraseñas ni termina TLS. R5 ve la identidad exterior traducida `203.0.113.70`, no la IP privada `192.168.137.x` del teléfono. La conexión TCP tiene al gateway como traductor. Esta primera versión admite **un teléfono** para no compartir una identidad de red entre visitantes.

## Estado

El paquete está instalado en gw, app, h4 y h5. El usuario confirmó que el Portal carga en su teléfono conectado al hotspot; el transporte registró conexiones de `192.168.137.182` al puerto 8443. También se verificaron HTTP 200 por la entrada NAT, contadores de sw5 y tráfico TLS con origen traducido `203.0.113.70` en Suricata. Los servicios del Portal y autorización exterior están activos. Quedan pendientes el inicio de sesión desde el teléfono, los permisos de cada rol, la revocación y el bloqueo real por R5.

En el ensayo actual, el transporte se ejecuta en segundo plano y está reservado a `192.168.137.182`. El certificado del Portal es autofirmado (`CN=Laboratorio SDN Grupo 2`) y tiene SAN `192.168.10.10`, por lo que el acceso mediante `192.168.137.1` muestra una advertencia del navegador. El certificado es válido del 15 de noviembre de 2026 al 15 de noviembre de 2027; la advertencia de confianza y nombre requiere configurar certificados adecuados antes de considerar el acceso listo para uso habitual.

## Instalación

1. Revisa `install_exterior.py`, `exterior_core.py` y `portal_exterior.py` antes de activar el paquete.
2. Mantén encendido el hotspot de Windows (`192.168.137.1`) y el acceso de la laptop al VNRT.
3. Ejecuta `Activar-Exterior.cmd`. Introduce las contraseñas de sudo únicamente en las terminales SSH que abre; no se guardan. Instala primero el gateway y los retornos de h4/h5, y activa app al final. El paso de app reinicia el Portal.
4. Conserva abierta la ventana que ejecuta `wifi_exterior.py`.
5. Conecta un teléfono al hotspot y abre `https://192.168.137.1:8443/`. Ese enlace sólo funcionará después de la instalación.

El Portal, LMS y los recursos mantienen los certificados TLS del laboratorio. El teléfono debe confiar en esos certificados para abrirlos; no se han emitido certificados públicos ni se han copiado claves privadas a la laptop. La validación del navegador se realiza manualmente.

Puertos del teléfono:

| Servicio | URL |
|---|---|
| Portal | `https://192.168.137.1:8443/` |
| LMS | `https://192.168.137.1:9447/` |
| Notas | `https://192.168.137.1:9445/` |
| Sistema administrativo | `https://192.168.137.1:9446/` |

El panel exterior del Portal incluye estos enlaces. El rol de la cuenta determina qué recursos se habilitan: estudiante → LMS; docente → LMS/Notas; administrativo → Sistema administrativo; visitante → sólo Portal. La autorización se consulta en la matriz vigente de MySQL.

Para volver a abrir el transporte tras una instalación exitosa, ejecuta `py -3 -B wifi_exterior.py` en esta carpeta. Antes de habilitar el acceso de visitantes, el transporte pide a app cerrar la sesión exterior anterior y verifica el retiro de sus permisos. Evita mantener dos instancias del transporte.

Mientras el programa siga abierto, si termina la conexión SSH, intenta recuperarla automáticamente con esperas de 2 a 30 segundos. Registra las desconexiones y los códigos de salida con fecha y hora. Durante la recuperación rechaza nuevas conexiones TLS del teléfono y sólo vuelve a habilitarlas después de confirmar el cierre de la sesión exterior anterior: será necesario iniciar sesión de nuevo. Ctrl+C o cerrar el proceso detiene el transporte; esta función no instala un servicio de inicio automático en Windows.

La propia laptop no ocupa el turno del teléfono. La entrada TLS está destinada a visitantes del hotspot; una visita desde la dirección de la laptop se rechaza. Para fijar el ensayo a un teléfono concreto puedes usar `--client-ip <IP del teléfono>`. Si se escribe la dirección sin `https://` y el navegador intenta HTTP, el transporte devuelve una redirección a HTTPS sin reservar identidad ni reenviar credenciales por HTTP.

En otra laptop, antes de abrir el transporte ejecuta `py -3 -B wifi_exterior.py --diagnostico` (versión `2026.12.13.3` o posterior). Comprueba SSH por clave y claves de host verificadas hacia gateway y app, el estado de `sdn-expo-exterior` y su puerto local 9462, sin cerrar sesiones ni abrir puertos. El modo normal y el diagnóstico muestran ahora el error SSH concreto, en lugar de atribuir cualquier fallo al servicio. Tener acceso al panel web del VNRT no implica tener este acceso SSH preparado. No copies claves privadas entre personas para resolverlo; autoriza la clave propia del operador. El diagnóstico puede ejecutarse mientras otro transporte está activo; para cambiar de laptop hay que detener primero el transporte anterior, porque comparten una sola identidad exterior.

## Cambios concretos

- **gw:** tabla nftables propia `ip g2_expo_native`. Sólo traduce cuatro puertos locales de la VM al Portal y los tres recursos por `ens4`. No añade una escucha pública en la red del campus ni modifica `lab6_gestion`, sus reglas SSH o la prueba `sdn_p03_exterior`.
- **app/h4/h5:** ruta `/32` a `203.0.113.70` por la interfaz de datos y gw `192.168.10.254`. La ruta existente de h5 a `203.0.113.2` se conserva.
- **app:** tabla separada `expo_external_sessions`, con permisos para el mismo usuario de BD del Portal. Los usuarios, contraseñas y permisos existentes se reutilizan, sin crear cuentas ni alterar sus roles.
- **Portal:** módulo WSGI adicional. Sólo atiende el origen exterior configurado; las peticiones de clientes internos se delegan a los manejadores existentes. Los archivos originales del Portal y del adaptador interno no se reescriben. Se activa mediante un drop-in nuevo de systemd.
- **Autorización exterior:** servicio `sdn-expo-exterior`, que comprueba la ubicación IP/MAC/puerto observada por Floodlight, instala y verifica reglas de recursos y las revoca al salir. Las reglas usan exclusivamente el prefijo `g2-expo-native-`.
- **Prioridades:** Portal/ARP 2500; recursos 5000/5001 con arrendamiento de 30 s. Los DROP de R5, prioridad 32000, prevalecen. No se alteran las prioridades ni políticas de R5.
- **Operación:** un endpoint de cierre sólo en `127.0.0.1:9462` de app permite al transporte local retirar la identidad exterior previa. No se publica en el hotspot.

El instalador crea respaldos bajo `/var/backups/sdn-expo-exterior/`. Valida la sintaxis de su lote nftables antes de aplicarlo; el lote afecta únicamente su propia tabla. El retorno del primer ensayo depende del árbol primario actual por sw1; la autorización falla si no se puede verificar el recorrido.

## Comprobaciones después de instalar

1. Confirmar que H1/H2/H3 sigan abriendo el Portal habitual.
2. Abrir el Portal desde el teléfono sin sesión: los recursos deben seguir cerrados.
3. Verificar que Floodlight observa `203.0.113.70` con la MAC de gw en sw5, puerto 3.
4. Probar cada rol, cerrar sesión y comprobar la revocación antes de cambiar de cuenta.
5. Revisar los contadores de las reglas propias en sw5 y el tráfico copiado a Suricata. No confundir la presencia de reglas con una conexión exitosa.
6. Probar posteriormente el bloqueo de esa identidad por R5 de forma coordinada y comprobar que interrumpe el acceso. Este instalador no genera ataques, no inyecta alertas, no modifica la lista negra y no reinicia R5.

HTTPS cifra los contenidos de aplicación: Suricata puede observar la conexión y metadatos TLS, pero una firma HTTP como la del User-Agent Nmap no se ve dentro de HTTPS sin otra configuración. La prueba HTTP existente de R5 sigue siendo un recorrido diferente.

## Desactivar

Cierra la ventana del transporte y ejecuta `Desactivar-Exterior.cmd`. Se retiran únicamente los servicios, la ruta, el drop-in y las reglas propios de este paquete; se restaura la entrada anterior del Portal. Se conservan los respaldos, los archivos del paquete y la tabla de auditoría exterior. Si el controlador no permite confirmar la limpieza, los permisos de recursos vencen en un máximo de 30 segundos.

## Pruebas

`python3 -B -m unittest -v test_exterior` ejecuta pruebas de rutas, matriz de roles, verificación de reglas, límites del transporte y aislamiento del Portal. En Windows se omiten las pruebas de Flask si no está instalado; en app se ejecutan usando dependencias existentes y dobles de prueba, sin cargar las credenciales ni modificar los servicios del laboratorio. Las pruebas automatizadas no sustituyen la comprobación del NAT, TLS y acceso físico del teléfono después de instalar.

La versión con recuperación automática pasó 18 pruebas en app (en Windows, 15 y 3 omitidas por falta de Flask). En una comprobación local se detuvo únicamente el proceso SSH del transporte: Python permaneció activo, abrió un nuevo túnel y confirmó el cierre de la sesión anterior en unos cuatro segundos. El Portal devolvió HTTP 200 por el túnel antes y después del corte. El cierre anterior que motivó esta mejora no dejó un error en los registros disponibles; su causa exacta no está confirmada.
