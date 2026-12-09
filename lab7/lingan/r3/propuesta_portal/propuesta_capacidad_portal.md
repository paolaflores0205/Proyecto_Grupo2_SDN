# Propuesta: capacidad del portal frente a conexiones a medio abrir

> Para el responsable del portal (R1). La preparó Luis Lingán el 08/12/2026 a partir de la campaña de R3. **No se cambió nada en el portal.**

## Problema

Con R3 A3 en bloqueo, cuando varios bots atacan el portal (192.168.10.10:443), R3 los bloquea en su switch de acceso en 1–3 s. Sin embargo, el portal deja de responder a **todos los usuarios** durante unos 60 s. Datos de la campaña del 08/12 (`campana_fanin_20261208_bloqueo/`):

| Corrida | Situación | Usuario legítimo |
| --- | --- | --- |
| C1 en observación (sin bloqueo) | Bots h2 + h3, 40 solicitudes cada uno en 5 s | Testigo h1: 30/33 HTTP 200 |
| C1 con bloqueo | Igual; reglas en sw2 a las 22:01:53 | Testigo h1: 2/33 HTTP 200 (sin respuesta desde 22:01:52 hasta el final de la corrida) |
| CAP con bloqueo | Usuarios a 1,5 sol./s y bots a mitad de la corrida | h1, sin regla: sin respuesta de 22:06:43 a 22:07:40 |

## Causa

El portal corre con `gunicorn --workers 1 --threads 2` (gunicorn 20.1.0, worker gthread). Cuando R3 instala la regla, las conexiones que los bots ya tenían abiertas quedan a medias: el portal espera el resto del handshake TLS, pero el switch descarta esos paquetes. En gunicorn 20.1, el handshake TLS ocupa un hilo y no tiene tiempo límite. Con solo 2 hilos, bastan 2 conexiones mudas para que el portal no atienda a nadie más.

**Reproducción sin tocar el portal.** En la VM app se levantó `/usr/bin/gunicorn`, la misma versión, en `127.0.0.1:18443`, con usuario sin privilegios, una app mínima y un certificado temporal. Se abrieron conexiones TCP que nunca envían el ClientHello y se consultó como un cliente normal cada 0,5 s durante 75 s. Script: `prueba_gunicorn.py`. Resultado: `resultado_prueba_gunicorn.jsonl`.

| Configuración | Conexiones mudas | Consultas normales exitosas |
| --- | --- | --- |
| Actual: `--workers 1 --threads 2` | 10 | 5/54: sin servicio durante toda la prueba |
| `--workers 4 --threads 16` | 10 | 150/150 |
| `--workers 4 --threads 16` | 40 | 148/148 |
| `--workers 4 --threads 32` | 40 | 149/149 |

## Propuesta

Subir la capacidad a **4 workers × 32 hilos**, es decir, 128 conexiones simultáneas. La VM app tiene 4 vCPU y 4,6 GB de RAM disponibles. El resto de `ExecStart` queda igual: bind, certificados, `--ssl-version 2`, logs, `--timeout 30` y `vnrt_mt_portal:app`.

**Por qué es seguro tener varios workers.** Se revisó el código en `/opt/sdn-portal-paso4`, siguiendo la cadena `vnrt_mt_portal` → `vnrt_avz7_portal` → `vnrt_portal_paso5` → `vnrt_portal_paso4`:

- `SECRET_KEY` sale del archivo de configuración, igual para todos los procesos.
- El token CSRF va en la sesión firmada de Flask, es decir, en la cookie.
- LoginGuard guarda los fallos en MySQL (`MySQLFailureStore`, con locks SQL).
- No se encontró estado mutable a nivel de módulo.

Aun así, después del cambio hay que probar el inicio y el cierre de sesión.

**Cómo aplicarlo.** Lo aplica el responsable del portal, con sudo, en la VM app. `99-multitable-d.conf` ya redefine `ExecStart`, así que el nuevo drop-in tiene que ordenarse después de él:

```bash
sudo tee /etc/systemd/system/sdn-portal.service.d/99-zz-capacidad.conf >/dev/null <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/gunicorn --workers 4 --threads 32 --bind 192.168.10.10:443 --certfile /etc/sdn-portal-paso4/server.crt --keyfile /etc/sdn-portal-paso4/server.key --ssl-version 2 --access-logfile - --error-logfile - --timeout 30 vnrt_mt_portal:app
EOF
sudo systemctl daemon-reload && sudo systemctl restart sdn-portal
systemctl show -p ExecStart --value sdn-portal | grep -o -- '--workers 4 --threads 32'
curl -sk -o /dev/null -w '%{http_code}\n' https://192.168.10.10/      # desde h1: 200
```

**Cómo revertirlo:**

```bash
sudo rm /etc/systemd/system/sdn-portal.service.d/99-zz-capacidad.conf
sudo systemctl daemon-reload && sudo systemctl restart sdn-portal
```

## Verificación después del cambio

1. Iniciar y cerrar sesión en el portal con una cuenta de prueba, y probar el bloqueo de LoginGuard (R1-03).
2. Repetir C1 con bloqueo: `python campana_fanin.py campana_fanin_<fecha>_portal --solo C1 --bloqueo`. Lo esperado es que el testigo h1 mantenga HTTP 200 mientras h2 y h3 quedan bloqueados.

## Límites

Esto amplía el margen; no elimina el problema. Con más de unas 128 conexiones mudas a la vez, el portal se saturaría igual. La solución de fondo es terminar TLS en un proxy con tiempo límite de handshake y de lectura, por ejemplo nginx con `client_header_timeout` corto, delante de gunicorn en 127.0.0.1. Ese cambio es mayor y queda como recomendación para el informe.
