# Proyecto TEL354 - Red SDN de Campus con Control de Acceso y Seguridad (Grupo 2)

**Para retomar el trabajo de XPOSTEM**, consulta [el estado de Orkestra, las decisiones de diseño y los pendientes](CONTEXTO.md).

Implementacion de una red SDN sobre el entorno VNRT (OpenFlow 1.3 + Floodlight + Open vSwitch) para el curso TEL354 (Redes Definidas por Software, PUCP, Ciclo 2026-2).

Integrantes:
- Paola Micaela Flores Calla
- Adrian Fidel Moreno Laureano
- Matthew Steve Salvador Sotelo
- Luis Alejandro Lingan Silva

## 1. Resumen de requerimientos

- **R1 (Control de acceso):** portal cautivo HTTPS, autenticacion contra MySQL (`sdn_g2`), bloqueo temporal ante intentos fallidos (`LoginGuard`) y programacion dinamica de reglas de sesion en `sw2`.
- **R2 (Acceso a recursos privilegiados):** pipeline OpenFlow 1.3 multitabla en `sw2` (Tablas 0, 10, 20 y 30) con politica `default-deny`, matriz de permisos por rol (`estudiante`, `docente`, `administrativo`, `visitante`) y revocacion selectiva desde la consola DTI.
- **R3 (Deteccion y mitigacion en intranet):** deteccion de escaneos de puertos, suplantacion IP-MAC-puerto y ataques distribuidos ("todos a uno") mediante Suricata, Kea DHCP y bloqueo temporal en switches de acceso.
- **R4 (Proteccion volumetrica en intranet):** monitoreo continuo de `sw3`/`sw2` via Floodlight REST, linea base adaptativa EWMA, clasificacion por bytes por paquete (BPP), mitigacion gradual en `sw2` (`meter=101` a 5 Mb/s vs `DROP`), consulta de rol en MySQL y puente de alertas DoS L7 (EVE JSON).
- **R5 (Seguridad perimetral):** espejo SPAN en `sw5` hacia Suricata, colector mTLS y bloqueo bidireccional automatico en `sw5` por reputacion IP/dominio, firmas ET Open y deteccion de sondeo HTTP/DNS.

### Programas de la exposición y acceso desde celulares

| Carpeta | Contenido y punto de entrada |
|---|---|
| [`stand/`](stand/README.md) | Inicio supervisado de Orkestra y los transportes; `Iniciar-Stand.cmd`, `Estado-Stand.cmd` y `Detener-Stand.cmd`. |
| [`orkestra/`](orkestra/README.md) | Panel interactivo, sala móvil, navegador de H1/H2/H3 y túnel de telemetría. |
| [`orkestra/backend-vnrt/`](orkestra/backend-vnrt/README.md) | Código del servidor de lecturas exportado de app y sus unidades systemd. |
| [`exterior-real/`](exterior-real/README.md) | Acceso web nativo del teléfono por gateway y sw5, instaladores por nodo y `wifi_exterior.py`. |
| [`exterior-real/R5_CELULAR.md`](exterior-real/R5_CELULAR.md) | Preparación y procedimiento del ensayo real R5 desde el teléfono. |

La laptop requiere Windows, Python y OpenSSH con claves propias autorizadas al gateway y app. Para diagnosticar otra laptop: `py -3 -B wifi_exterior.py --diagnostico`. La IP `192.168.137.1` corresponde al adaptador del hotspot; no debe asignarse arbitrariamente a la conexión Wi-Fi/Ethernet habitual. La primera versión exterior admite un teléfono y un transporte activo a la vez.

El Portal y LMS se comprobaron desde el teléfono en el laboratorio existente. La entrada NAT y la firma del ensayo R5 ya se aplicaron; se verificaron sus reglas y HTTP 200 por el camino de ensayo. Sigue pendiente confirmar desde el celular la alerta, el bloqueo y la recuperación reales. Los instaladores reutilizan los módulos y servicios del VNRT descritos en el repositorio; no incluyen contraseñas, claves privadas, cuentas reales ni volcados de bases de datos.

### Duración de los bloqueos en la exposición

Cada bloqueo nuevo de R3, R4 o R5 dura **60 segundos**, incluso en caso de reincidencia. R3 usa un único valor en `r3.durations_s`. R4 usa 60 tanto en `base_timeout_s` como en `escalated_timeout_s`. R5 fija la base, el máximo y el plazo por lista de bloqueo en 60, con factor 1. Una vez que vence la regla, otra detección puede originar un nuevo bloqueo.

El límite de velocidad de R4, los bloqueos de cuentas del portal y los turnos de Orkestra tienen plazos independientes. Los informes y registros de ensayos anteriores conservan la duración que tuvieron en su fecha.

En la VM `app`, `despliegue-portable/bloqueos_60s.py` comprueba la configuración sin escribir. La opción `--aplicar` requiere privilegios de administrador, crea un respaldo en `/var/backups/` y reinicia solo los servicios afectados. Conserva las demás claves de los archivos de configuración.

## 2. Topologia de red (VNRT - 14 VMs)

- **Red de gestion (OOB):** `192.168.0.0/24`
- **Plano de datos:** `192.168.10.0/24`

| VM | IP Gestion | IP Datos | Rol |
| --- | --- | --- | --- |
| `ctrl` (floodlight) | 192.168.0.10 | - | Controlador Floodlight (OpenFlow 1.3 en TCP 6653, REST en 8080) |
| `sw1` - `sw5` | 192.168.0.11 - .15 | - | Switches Open vSwitch (`br-sdn`): `sw1`/`sw4` nucleo, `sw2` acceso, `sw3` servicios, `sw5` frontera |
| `app` | 192.168.0.20 | 192.168.10.10 | Portal HTTPS (443), Consola DTI (8443), MySQL, Kea DHCP, `sdn-r1`, `sdn-p03-events`, `sdn-r4`, `sdn-r5` |
| `h1`, `h2`, `h3` | 192.168.0.21 - .23 | 192.168.10.1 - .3 | Clientes de intranet conectados a `sw2` (puertos 3, 4 y 5) |
| `h4` | 192.168.0.24 | 192.168.10.102 | Servidor Notas (443) y Administracion (8443) en `sw3` puerto 3 |
| `h5` | 192.168.0.25 | 192.168.10.101 | Servidor LMS (443) y servicio de ensayo (8080) en `sw3` puerto 4 |
| `suricata` (ids) | 192.168.0.30 | - | Suricata IDS pasivo + colectores R3 y R5 |
| `gw` | 10.20.12.231 / 192.168.0.1 | 192.168.10.254 | Gateway exterior con `nftables` y DNAT acotado |

## 3. Estructura del repositorio

```text
.
├── README.md
├── despliegue-portable/          # Scripts y configuracion base del despliegue inicial
├── modulos/
│   ├── r1_r2_portal_adaptador/   # /opt/sdn-portal-paso4 (portal, adaptador multitabla, access/)
│   ├── r1_r2_consola_dti/        # /opt/sdn-admin-paso7 (Consola DTI y grafica en vivo R4)
│   ├── r3_intranet_ids/
│   │   ├── app/                  # /opt/sdn-p03 en VM app
│   │   └── suricata/             # /opt/sdn-p03 en VM suricata (config/: marker.rules y suricata.yaml de R3)
│   ├── r4_volumetrico/
│   │   ├── app/                  # /opt/sdn-r4 (daemon, logica adaptativa y pruebas unitarias)
│   │   └── sw2/                  # ensure-r4-meter101.sh para persistencia del meter=101
│   └── r5_perimetral/
│       ├── app/                  # /opt/sdn-r5/current (r5/, access/, tests/, tools/, config/ con policy.json y blacklist.txt, bin/ con el script de feeds)
│       └── suricata/             # /opt/sdn-r5-collector en VM suricata (rules/: regla propia SID 1000005)
├── systemd/
│   ├── app/                      # Unidades sdn-*.service y drop-ins (*.conf)
│   ├── sw2/                      # sdn-r4-meter.service y sdn-r4-meter.timer
│   └── suricata/                 # sdn-p03-ids (+ drop-ins), sdn-p03-collector, sdn-p03-mirror-transport y sdn-r5-collector
└── config_ejemplos/              # Plantillas de configuracion sin credenciales reales
└── presentacion_final_lingan/    # Guias, scripts de demo y diagramas de la presentacion final (R3 y R5)
```

## 4. Requisitos previos

- Ubuntu 24.04 LTS en las VMs de aplicacion, switches y sensor IDS.
- Python 3.12 con `flask`, `gunicorn`, `pymysql`, `requests`.
- Open vSwitch 3.3.9 configurado con bridge `br-sdn` en modo `OpenFlow13` apuntando a `tcp:192.168.0.10:6653`.
- Controlador Floodlight corriendo en `192.168.0.10` (puerto OpenFlow `6653` y REST en `8080`).
- MySQL 8.0 en `app` con la base de datos `sdn_g2` y Kea DHCPv4 configurado.
- Suricata 7.0 en la VM `suricata` recibiendo los espejos SPAN/GRE de `sw2`, `sw3` y `sw5`.

## 5. Pasos de despliegue

### 5.1 Copiar codigo y unidades en la VM `app`

```bash
sudo mkdir -p /opt/sdn-portal-paso4 /opt/sdn-admin-paso7 /opt/sdn-p03 /opt/sdn-r4 /opt/sdn-r5/current
sudo cp -r modulos/r1_r2_portal_adaptador/* /opt/sdn-portal-paso4/
sudo cp -r modulos/r1_r2_consola_dti/* /opt/sdn-admin-paso7/
sudo cp -r modulos/r3_intranet_ids/app/* /opt/sdn-p03/
sudo cp -r modulos/r4_volumetrico/app/* /opt/sdn-r4/
sudo cp -r modulos/r5_perimetral/app/* /opt/sdn-r5/current/
sudo cp -r systemd/app/* /etc/systemd/system/
```

Nota: el drop-in `systemd/app/sdn-portal.service.d/99-zz-capacidad.conf` configura Gunicorn con `--workers 4 --threads 32` para evitar agotamiento de hilos ante conexiones TLS interrumpidas durante bloqueos de R3.

### 5.2 Configurar credenciales y certificados (no incluidos en el repo)

Por seguridad, el repositorio no incluye llaves privadas ni contraseñas. Antes de levantar los servicios, crear en `app`:
- `/etc/sdn-portal-paso4/config.json` y certificados TLS del portal (`server.crt`, `server.key`).
- `/etc/sdn-admin-paso7/config.json` y certificados TLS de la consola DTI.
- `/etc/sdn-r4/config.json` y `/etc/sdn-r4/db_ro.json` usando como base los archivos de `config_ejemplos/` (permisos `0640 root:ubuntu`).
- Certificados mTLS de R3 y R5 en `/etc/sdn-p03/pki/` y `/etc/sdn-r5/tls/`.
- `/etc/sdn-p03/receiver.json` y `/etc/sdn-p03/flows.json` de R3, a partir de `config_ejemplos/r3_receiver.example.json` y `config_ejemplos/r3_flows.example.json`, y `/etc/sdn-p03/private-guard.nft` desde `modulos/r3_intranet_ids/app/`.
- R5: `/etc/sdn-r5/service.json` desde `config_ejemplos/r5_service.example.json`; `/etc/sdn-r5/policy.json` y `/etc/sdn-r5/blacklist_local.txt` desde `modulos/r5_perimetral/app/config/` (`policy.json` y `blacklist.txt`); el script de feeds con `sudo install -m 755 modulos/r5_perimetral/app/bin/sdn-r5-update-feed.sh /usr/local/bin/` y `sudo systemctl enable --now sdn-r5-feed-update.timer` (ET Compromised + Spamhaus DROP cada dia a las 04:00).

En MySQL (`sdn_g2`), crear el usuario de solo lectura para R4:

```sql
CREATE USER IF NOT EXISTS 'sdn_r4_ro'@'127.0.0.1' IDENTIFIED BY '<PASSWORD>';
GRANT SELECT ON sdn_g2.sessions TO 'sdn_r4_ro'@'127.0.0.1';
GRANT SELECT ON sdn_g2.roles TO 'sdn_r4_ro'@'127.0.0.1';
FLUSH PRIVILEGES;
```

### 5.3 Configurar persistencia del meter OpenFlow 1.3 en `sw2`

```bash
sudo cp modulos/r4_volumetrico/sw2/ensure-r4-meter101.sh /usr/local/sbin/
sudo chmod +x /usr/local/sbin/ensure-r4-meter101.sh
sudo cp systemd/sw2/sdn-r4-meter.service systemd/sw2/sdn-r4-meter.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sdn-r4-meter.timer
sudo ovs-ofctl -O OpenFlow13 dump-meters br-sdn
```

### 5.4 Copiar colectores en la VM `suricata`

```bash
sudo mkdir -p /opt/sdn-p03 /opt/sdn-r5-collector
sudo cp -r modulos/r3_intranet_ids/suricata/* /opt/sdn-p03/
# R3: reglas propias (SID 1103001-1103013) y configuracion de la instancia dedicada de Suricata
sudo mkdir -p /etc/sdn-p03/pki /var/lib/sdn-p03 /var/log/suricata-p03
sudo cp modulos/r3_intranet_ids/suricata/config/marker.rules modulos/r3_intranet_ids/suricata/config/suricata.yaml /etc/sdn-p03/
# collector.json a partir de config_ejemplos/r3_collector.example.json (rutas reales de la PKI mTLS)
sudo cp config_ejemplos/r3_collector.example.json /etc/sdn-p03/collector.json
sudo cp -r systemd/suricata/* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sdn-p03-mirror-transport sdn-p03-ids sdn-p03-collector
sudo cp modulos/r5_perimetral/suricata/collector.py /opt/sdn-r5-collector/
# R5: collector.json a partir de config_ejemplos/r5_collector.example.json (rutas reales de /etc/sdn-r5/tls/)
sudo mkdir -p /etc/sdn-r5/tls /var/lib/sdn-r5-collector && sudo chown ubuntu:ubuntu /var/lib/sdn-r5-collector
sudo cp config_ejemplos/r5_collector.example.json /etc/sdn-r5/collector.json
# R5: regla propia de ensayo (SID 1000005, severidad media) agregada al final de las reglas ET Open
cat modulos/r5_perimetral/suricata/rules/g2-r5-local.rules | sudo tee -a /var/lib/suricata/rules/suricata.rules
sudo systemctl reload suricata
sudo systemctl daemon-reload
sudo systemctl enable --now sdn-r5-collector
```

Nota: el `suricata.yaml` compartido de la VM `suricata` tiene `ja3-fingerprints: yes` (activado el 10/12/2026); el resto es la configuracion por defecto de Suricata 7.0.

### 5.5 Levantar servicios en `app`

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sdn-rest-tunnel sdn-portal sdn-r1 sdn-admin sdn-p03-events sdn-r4 sdn-r5
systemctl is-active sdn-rest-tunnel sdn-portal sdn-r1 sdn-admin sdn-p03-events sdn-r4 sdn-r5
```

## 6. Comandos de verificacion y pruebas

### 6.1 Verificar estado base de switches y servicios

```bash
# En app: verificar 5 switches conectados en Floodlight
curl -s http://127.0.0.1:8080/wm/core/controller/switches/json | python3 -m json.tool

# En sw2: verificar flujos base y meter=101
sudo ovs-ofctl -O OpenFlow13 dump-flows br-sdn
sudo ovs-ofctl -O OpenFlow13 dump-meters br-sdn
```

### 6.2 Pruebas de R1 y R2 (control de acceso y roles)

```bash
# Desde h1 (sin sesion): el LMS debe estar bloqueado (000)
curl -sk --max-time 3 -o /dev/null -w "LMS:%{http_code}\n" https://192.168.10.101/

# En sw2: verificar que no hay regla de sesion para h1 en Tabla 10
sudo ovs-ofctl -O OpenFlow13 dump-flows br-sdn table=10 | grep 192.168.10.1

# Luego de iniciar sesion en https://192.168.10.10/ desde h1:
curl -sk --max-time 3 -o /dev/null -w "LMS:%{http_code}\n" https://192.168.10.101/
curl -sk --max-time 3 -o /dev/null -w "Notas:%{http_code}\n" https://192.168.10.102/
```

Para abrir la Consola DTI desde un equipo externo mediante tunel SSH:

```bash
ssh -L 8443:192.168.0.20:8443 vnrt-gw
# Abrir https://localhost:8443 en el navegador
```

### 6.3 Pruebas de R3 (intranet)

```bash
# En app y suricata: comprobar servicios activos
systemctl is-active sdn-p03-events
ssh suricata "systemctl is-active sdn-p03-ids sdn-p03-collector"
```

### 6.4 Pruebas de R4 (unitarias y en vivo)

```bash
# Pruebas unitarias en app (20 adaptativas + 3 base)
cd /opt/sdn-r4 && python3 -m unittest discover -v -p "test_*.py"

# Verificar estado limpio de R4
python3 /opt/sdn-r4/sdn_r4.py status

# En h2 (con iperf3 -s corriendo en h5 puerto 5201):
# 1) Flood de paquetes pequenos -> dispara DROP (prioridad 1600 en sw2)
iperf3 -c 192.168.10.101 -p 5201 -u -b 2M -l 64 -t 15

# 2) Carga pesada con paquetes grandes -> dispara METER 5 Mb/s (prioridad 1550 en sw2)
iperf3 -c 192.168.10.101 -p 5201 -u -b 18M -l 1350 -t 15

# Limpiar reglas temporales de R4 despues de las pruebas (en app)
python3 /opt/sdn-r4/sdn_r4.py cleanup && sudo systemctl restart sdn-r4.service
```

### 6.5 Pruebas de R5 (perimetral)

```bash
# En app: verificar salud de R5 y pruebas unitarias
curl -s http://127.0.0.1:9451/health
cd /opt/sdn-r5/current && python3 -m unittest discover -v -s tests

# En sw5: verificar bloqueos perimetrales activos (prioridad 32000)
sudo ovs-ofctl -O OpenFlow13 dump-flows br-sdn | grep priority=32000
```
