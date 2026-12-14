# Codex compartiendo el código en H3

Dos personas se conectan por SSH a **H3, 192.168.0.23**, mediante el gateway
`ubuntu@10.20.12.231`. Cada una usa su cuenta Linux y su sesión de Codex, pero
ambas abren **`/srv/sdn-codex/proyecto`**, rama `expo_xpostem`.
Los cambios en esa carpeta son visibles para ambos inmediatamente. Los chats
y las credenciales siguen siendo personales. Coordinar archivos o turnos:
dos agentes pueden sobrescribir una edición si trabajan en el mismo archivo.

## Alcance y recursos

H3 conserva su función de cliente SDN y sus interfaces `ens3` y `ens4`.
La instalación agrega cuentas sin sudo: `sdn-luis` y `sdn-companero`.
Cada cuenta tiene un límite agregado de CPU del 15 %, memoria máxima de
480 MiB, memoria alta de 384 MiB y 128 tareas. Incluye su Codex, terminales
y pruebas, aunque abra varias conexiones. No se limita al usuario `ubuntu`.

Código, ejecutables oficiales y directorios personales están dentro de una
imagen ext4 de **1280 MiB**. Se conserva una reserva mínima de **700 MiB** en
la raíz al crear la imagen; esa reserva no es una cuota del sistema completo.
Los hogares tienen permisos privados y cada usuario conserva su propio
`~/.codex/auth.json`. No se copian sesiones ni contraseñas de otro usuario.

La unidad de montaje es una dependencia opcional de `multi-user.target`;
no se añade una dependencia obligatoria a SSH o a servicios SDN. No se
modifican interfaces, rutas, firewall, controladores, Suricata ni servicios
de otras VMs. Hay consumo de recursos mientras trabajan; para medir R3
o presentar el stand con toda la capacidad de H3, pausar el desarrollo.
Una tarea pesada puede alcanzar el límite de su cuenta y terminarse.

Las herramientas del stand que requieren Windows/hotspot permanecen en la
laptop. Editar código en H3 no despliega automáticamente cambios en las
VMs ni actualiza programas que ya están ejecutándose en Windows.

## Preparación e instalación

Esta carpeta contiene el código del instalador, no claves ni paquetes.
El operador coloca `luis.pub` y `companero.pub` en
`/home/ubuntu/sdn-codex-preparacion/` con permisos del directorio 700.
Copiar allí `prepare_h3.py` e `install_h3.py`. Nunca subir una clave privada.

Ejecutar el preparador como `ubuntu` en H3, manteniendo la conexión abierta:

```sh
systemd-run --user --quiet --wait --pipe --collect \
  --unit=sdn-codex-preparacion -p CPUQuota=15% -p MemoryMax=480M \
  -p MemorySwapMax=0 \
  /usr/bin/python3 /home/ubuntu/sdn-codex-preparacion/prepare_h3.py
```

Descarga el paquete Linux oficial del repositorio `openai/codex`, valida su
SHA-256 publicado, prepara una copia limpia de la rama y registra la versión
y el commit en `manifest.json`. Todavía no crea cuentas ni cambia el sistema.
Rechaza un paquete demasiado grande y una copia del proyecto con cambios.

Para revisar el plan, ejecutar sin opciones:

```sh
python3 /home/ubuntu/sdn-codex-preparacion/install_h3.py
```

Después, el operador abre **`Instalar-H3-Desarrollo.cmd`** desde Windows.
Pide la contraseña sudo de `ubuntu` únicamente en esa terminal. El instalador
compara direcciones y rutas antes y después; comprueba los límites de memoria,
`codex --version` y que ambas cuentas puedan editar un archivo compartido.
Las claves se habilitan al terminar esas comprobaciones.

Si algo falla, queda el acceso de desarrollo pausado para revisar el error.
No reinicia la red. Una instalación ya completada no sobrescribe el proyecto,
la configuración personal ni las credenciales al volver a ejecutar `--apply`.

### Sandbox en Ubuntu 24.04

La prueba posterior a instalar detectó `bwrap: loopback: Failed RTM_NEWADDR`:
AppArmor impedía crear el namespace del ayudante integrado. El app-server
responde, pero los comandos aislados necesitan este requisito adicional.

Copiar también `fix_sandbox_h3.py` al directorio de preparación y ejecutar,
como `ubuntu`, sin sudo:

```sh
python3 /home/ubuntu/sdn-codex-preparacion/fix_sandbox_h3.py
```

Descarga **sin instalar paquetes globales** `apparmor-profiles` mediante APT,
valida el SHA-256 del índice y adapta el perfil Ubuntu `bwrap-userns-restrict`
al ayudante de este runtime. Cambia la ruta de adjunción y los nombres de
los perfiles para no sustituir perfiles de otros programas. Conserva la
denegación de capacidades para los procesos hijos. Compila el perfil sin
cargarlo en el kernel durante la preparación.

El operador abre **`Ajustar-Sandbox-H3.cmd`** para cargar únicamente ese perfil
en `/etc/apparmor.d/sdn-codex-bwrap` y colocar un enlace del ayudante en el PATH
privado de Codex. Requiere sudo para cargar la política del kernel. Conserva
`kernel.apparmor_restrict_unprivileged_userns`, las interfaces y las rutas.
Comprueba bajo las dos cuentas que se pueda escribir en el proyecto, que se
rechace escribir fuera de él y que la red esté en otro namespace. Registra
el resultado en `/etc/sdn-codex-dev/sandbox.json` sólo si todo pasa.

La primera versión de la comprobación omitía `-P :workspace`: el comando de
diagnóstico usaba sólo lectura y fallaba con `Read-only file system` al crear
su archivo de prueba, después de cargar correctamente el perfil. La versión
corregida selecciona el perfil integrado `:workspace` explícitamente. Ese error
de comprobación no deshace la carga del perfil ni indica que se modificara la
red. Se puede verificar sin sudo desde la cuenta personal:

```sh
cd /srv/sdn-codex/proyecto
codex sandbox -P :workspace -- python3 -c 'from pathlib import Path; import tempfile; f=tempfile.NamedTemporaryFile(dir="."); f.write(b"ok"); f.close(); print("escritura OK")'
# Comprueba también la protección exterior y el namespace de red:
python3 h3-desarrollo/fix_sandbox_h3.py --check
```

Referencia: [requisitos de sandbox de Codex para Ubuntu](https://learn.chatgpt.com/docs/sandboxing#prerequisites).

## Conectarse desde las dos laptops

1. Mantener el acceso habitual al VNRT/gateway en ambas laptops.
2. Copiar el bloque correspondiente de [ssh-config.ejemplo](ssh-config.ejemplo)
   a `%USERPROFILE%\.ssh\config`; conservar la configuración previa.
   `IdentityFile` es la clave privada de **esa persona**, nunca la de su compañero.
   Ambas máquinas deben tener las claves de host verificadas del gateway y H3
   en `known_hosts`; si faltan, verificarlas por el acceso habitual al laboratorio.
3. Comprobar `ssh sdn-h3-luis` o `ssh sdn-h3-companero`.
4. Cada persona autentica su propia cuenta de Codex en su sesión SSH:

   ```sh
   codex login --device-auth
   ```

   Seguir el enlace y código que muestre su terminal. Si el método no está
   habilitado para su cuenta, usar el método de inicio de sesión admitido
   por Codex; no compartir `auth.json` entre usuarios.
5. En Codex de escritorio: **Settings → Connections → SSH**, agregar el alias
   y abrir **`/srv/sdn-codex/proyecto`**. Trabajar sobre esa carpeta actual
   cuando quieran ver exactamente los mismos archivos; un worktree separado
   guarda sus cambios en otro directorio.

También pueden trabajar por terminal:

```sh
cd /srv/sdn-codex/proyecto
codex
```

El repositorio se consulta sin autenticación por ser público. Para hacer push
desde H3, cada persona debe configurar su propia autorización de GitHub;
no se instalan tokens compartidos. No abrir puertos públicos de Codex ni
reenviar el agente SSH como requisito de esta instalación.

Referencia: [conexiones SSH oficiales de Codex](https://learn.chatgpt.com/docs/remote-connections#connect-to-an-ssh-host).

## Control del operador

Desde una sesión SSH de `ubuntu` en H3:

```sh
# Estado: no necesita sudo.
python3 /etc/sdn-codex-dev/install_h3.py --status

# Cierra las sesiones de las dos cuentas nuevas y rechaza nuevos accesos.
sudo python3 /etc/sdn-codex-dev/install_h3.py --pause

# Habilita nuevamente las dos cuentas.
sudo python3 /etc/sdn-codex-dev/install_h3.py --resume
```

Guardar cambios antes de pausar. `ubuntu` conserva su acceso normal.
El contenido del proyecto y los directorios privados quedan conservados.
Si se llena el volumen de desarrollo, liberar únicamente archivos propios
dentro de ese volumen; no borrar la imagen ni el directorio montado.

## Validación

En H3, desde esta carpeta, sin sudo:

```sh
python3 -m unittest -v test_install_h3.py
python3 -m unittest -v test_sandbox_h3.py
```

Estas pruebas verifican los rechazos y la vista previa sin cambios de sistema.
La comprobación de claves SSH reales, del inicio de sesión personal, del
sandbox y del app-server requiere completar la instalación y conectar cada
cuenta. Verificar además la conectividad de H3 y el estado del laboratorio
antes de usarlo durante una exposición.

La comprobación real posterior verificó el acceso SSH de `sdn-luis`, el
protocolo `initialize` del app-server, los límites de ambas cuentas, la
privacidad de los hogares y Portal HTTP 200 desde `ens4`. La conexión SSH
de `sdn-companero` debe comprobarse desde la laptop que tiene su clave privada.

El volumen acotado deja aproximadamente 662 MiB para proyecto y estados al
instalar esta versión. `codex doctor` señala menos de 1 GiB como fallo de
espacio y recomienda 5 GiB; el app-server sí inició y respondió con el
espacio actual. Vigilar `df -m /srv/sdn-codex`: la capacidad es limitada y
una tarea con descargas grandes puede agotarla. No ampliar el volumen
automáticamente a costa de la reserva de la raíz.
