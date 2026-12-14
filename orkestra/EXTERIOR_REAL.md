# Acceso nativo desde el hotspot a través de R5

Objetivo confirmado: el teléfono abre el Portal con su navegador, como cliente exterior, y sus conexiones atraviesan sw5. No se usan H1/H2/H3 como clientes intermediarios ni se reproduce evidencia para afirmar que hubo un bloqueo.

## Estado comprobado

- Hotspot de la laptop: 192.168.137.1/24.
- Gateway VNRT: 10.20.12.231; gestión 192.168.0.1; datos 192.168.10.254.
- Portal HTTPS: 192.168.10.10:443; servicio activo en app.
- R5 activo; cinco switches conectados y sw5 conectado; existe g2-p03-exterior.
- El gateway no obtuvo respuesta del Portal por su interfaz de datos durante la comprobación.
- El acceso SSH con llave funciona. Las operaciones administrativas del gateway requieren sudo interactivo. El usuario aportó el ruleset completo: `lab6_gestion.forward` descarta por defecto y permite SSH de gestión y el HTTP de la prueba exterior existente; no hay entrada al Portal por datos.
- El Portal actual rechaza un login cuyo origen no figure en CLIENTS: devuelve 403, «Inicia sesión desde un terminal registrado de la red de datos».
- El adaptador actual genera el clasificador de sesión y la autorización para el pipeline de sw2. Registrar una IP exterior sin adaptar ese recorrido no completa el acceso.

## Recorrido a preparar

Teléfono → hotspot → transporte de la laptop al gateway → interfaz de datos del gateway → sw5 → Portal o recurso permitido.

La laptop puede transportar conexiones, pero no debe convertirlas en solicitudes originadas por H1/H2/H3. Si se usa NAT en la entrada, se necesita una identidad exterior diferenciada por teléfono o limitar expresamente el primer ensayo a un solo cliente; una única IP compartida mezclaría las sesiones de R1.

## Trabajo necesario

1. La configuración vigente de nftables ya fue revisada a partir de la salida aportada por el usuario.
2. Consultar el inventario vigente y reservar la identidad exterior y su recorrido por sw5. Conservar separados datos y gestión.
3. Preparar únicamente las entradas TCP de Portal y de los tres recursos, junto con el retorno por la red de datos. Mantener cerrados los recursos hasta la autorización del rol.
4. Añadir el reconocimiento del cliente exterior y su autorización en R1/R2. Preparar ese cambio separado del comportamiento existente de los clientes internos.
5. Dar al navegador direcciones alcanzables desde el hotspot para Portal, LMS, Notas y Sistema administrativo. Preparar TLS y los enlaces nativos; no incrustar páginas.
6. Verificar el recorrido real en los contadores de sw5 y en el espejo IDS. Comprobar que un DROP de R5 prevalezca sobre las reglas temporales del cliente exterior.

## Validación pendiente

- Sin sesión: Portal disponible y recursos protegidos inaccesibles.
- Cada rol: permisos reales de la matriz y revocación al cerrar sesión.
- Dos teléfonos: ausencia de mezcla de identidad y permisos.
- Evidencia de entrada por sw5 y recepción en Suricata.
- Distinguir el tráfico HTTPS, cuyos contenidos de aplicación están cifrados, de la prueba HTTP existente de R5; no asumir que una firma HTTP puede verse dentro de TLS.
- Recuperación: retirar sólo los elementos nuevos de esta entrada y conservar el funcionamiento previo del laboratorio.

## Paquete preparado

La implementación revisable está en `../exterior-real/README.md`. Utiliza retransmisión TCP transparente hacia el gateway y una tabla NAT propia para presentar un único teléfono de ensayo como `203.0.113.70` en sw5. Añade sesiones y reglas exteriores separadas; las funciones internas de R1/R2 se conservan. El inventario real confirmó app en sw5/4 y gw en sw5/3.

El paquete está instalado en gw, app, h4 y h5. El usuario confirmó que el Portal nativo carga desde su teléfono conectado al hotspot, y el transporte registró la conexión. Se verificaron contadores de sw5 y TLS de la identidad exterior en Suricata. Siguen pendientes el inicio de sesión desde el teléfono, los permisos y la revocación por rol y el bloqueo real por R5. El estado detallado está en `../exterior-real/README.md`. La sala móvil anterior sigue utilizando hosts internos y sus retos R5 siguen siendo reproducción de evidencia.
