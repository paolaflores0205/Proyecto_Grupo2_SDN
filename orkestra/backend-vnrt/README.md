# Backend Orkestra del VNRT

Código exportado de `/opt/orkestra-live` de app (`192.168.0.20`) para conservar también la parte que entrega lecturas al panel de la laptop. Las unidades de `systemd/` corresponden a las instaladas en el laboratorio.

- `web.py`: servidor de sólo lectura en `127.0.0.1:8765`, con `/api/map`, `/api/live` y páginas auxiliares.
- `network.py` y `telemetry.py`: contadores y reglas de Floodlight, inventario y resumen del detector. Toman muestras mientras hay un observador y descartan datos caducados.
- `snapshot.py`: genera el agregado de sesiones, roles y registros R3/R4/R5 para `/run/orkestra-live/sample.json`.
- `index.html`, `mapa.html`, `lab.html`: páginas servidas por este backend; el runner de la laptop usa además su propio `orkestra/lab.html`.
- `systemd/`: servicio web, muestreo y temporizador.

La instalación se realiza en app, con los módulos R1–R5 y las rutas de configuración ya preparados. Los archivos Python/HTML van bajo `/opt/orkestra-live/`; las unidades van bajo `/etc/systemd/system/`. Después de revisar las rutas y permisos se ejecutan `systemctl daemon-reload` y `systemctl enable --now orkestra-live.service orkestra-sample.timer` con privilegios administrativos.

El servicio web permanece en loopback y se alcanza mediante el túnel SSH de `orkestra/tunel_vnrt.py`. No se publica directamente en Internet. Las rutas locales y controles de aislamiento de las unidades deben revisarse para otro laboratorio. Los archivos de configuración y credenciales de `/etc` y los registros reales de `/var/lib` no forman parte de esta exportación.
