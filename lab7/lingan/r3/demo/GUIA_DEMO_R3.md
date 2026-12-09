# Guion de la demo de R3 – Detección y bloqueo de amenazas internas

> Ensayado en el VNRT el 08/12/2026 a las 16:34 UTC: h3 escaneó el portal, R3 lo bloqueó en sw2 0,8 s después de la alerta y h3 perdió el portal 29 s mientras h1 siguió entrando normal. Registro del ensayo: `lab7/lingan/r3/ensayo_demo_20261208/`.
>
> **Ensayo completo (secciones 3 y 3b) el 09/12/2026, 14:22 UTC, con el portal en 4 × 32:**
> - Escaneo desde h3: alerta → regla 307 ms; h3 sin portal 28 s y de vuelta solo.
> - Bots h2 + h3: dos `ataque_coordinado`, alerta → regla 925 y 1383 ms; h2 bloqueado 30 s y h3 60 s (reincidente).
> - h1 respondió 200 en las 108 consultas.
> - Al final quedaron 0 reglas.
>
> Registro: `lab7/lingan/r3/ensayo_demo_20261209_1422/`. Se repite con `bash lab7/lingan/r3/ensayar_demo.sh`.

## La idea en una frase

Un host **de adentro** (h3) se pone a escanear puertos. Suricata lo ve por el espejo de su switch, el receptor R3 decide y pone una regla DROP **en el switch de acceso de h3 (sw2)**, solo para h3 y solo hacia el destino atacado. A los 30 s la regla vence sola. Los demás (h1) nunca notan nada.

## 1. Terminales (abrirlas antes de empezar)

Todas desde tu PC, con la llave SSH que ya tienes. **No hace falta sudo en ningún paso.**

| Terminal | Para qué | Comando de entrada | Comando de la demo |
| --- | --- | --- | --- |
| **T1 · Controlador** | Ver las reglas R3 en sw2/sw3 | `ssh -p 5800 ubuntu@10.20.12.231` | `~/r3_demo/ver_reglas_r3.sh` |
| **T2 · App** | Ver las decisiones del receptor | `ssh -p 5810 ubuntu@10.20.12.231` | `~/r3_demo/ver_incidentes.sh` |
| **T3 · h1** (usuario normal) | Portal cada 2 s | `ssh -p 5811 ubuntu@10.20.12.231` | `~/r3_demo/ver_portal.sh` |
| **T4 · h3** (atacante, vista) | Portal cada 2 s | `ssh -p 5813 ubuntu@10.20.12.231` | `~/r3_demo/ver_portal.sh` |
| **T5 · h3** (atacante, ataque) | Lanzar el escaneo y el bot | `ssh -p 5813 ubuntu@10.20.12.231` | `python3 ~/r3_demo/escaneo.py` · `python3 ~/r3_demo/bots.py` |
| **T6 · h2** (segundo bot) | Solo para «todos a uno» | `ssh -p 5812 ubuntu@10.20.12.231` | `python3 ~/r3_demo/bots.py` |

Ordénalas en pantalla así: T3 y T4 lado a lado arriba (se ve el contraste h1/h3), T1 y T2 abajo, T5 pequeña.

T1 refresca cada ~3 s (consulta dos switches por vuelta), así que la cuenta de «quedan N s» baja de 3 en 3.

## 2. Comprobación previa (5 min antes, sin público)

Desde la PC, primero el chequeo general (~1 min, solo lectura). Revisa CPU de todas las VMs, servicios, portal, LMS, Floodlight, reglas pegadas y modos de R3 y R5:
```powershell
python C:\Users\ASUS\Desktop\PROYECTOSDN\lab7\lingan\verificar_antes_demo.py
```
Debe terminar en `TODO OK`. Si `app: CPU` sale en FALLA (steal alto), el portal y R1 van a estar lentos: avisa al grupo y prepara el plan B (sección 7).

En **T2 (app)**:
```bash
systemctl is-active sdn-p03-events
python3 -c "import json;print(json.load(open('/etc/sdn-p03/receiver.json'))['r3']['mode'])"
```
Debe decir `active` y `enforce`.

En **T1 (controlador)**, `~/r3_demo/ver_reglas_r3.sh` debe mostrar `sw2: sin reglas R3` y `sw3: sin reglas R3`. Si aparece una regla vieja, espera a que venza (como mucho 120 s).

Pídele a Paola o Adrián que confirmen que la VM suricata sigue activa (o compruébalo tú: `ssh -p 5808 ubuntu@10.20.12.231 'systemctl is-active sdn-p03-ids sdn-p03-collector'` → dos `active`).

> ⚠️ **No ensayes con h3 en los 10 minutos previos.** R3 recuerda a los reincidentes durante 10 min: el segundo bloqueo dura 60 s y el tercero 120 s. Si quieres ensayar justo antes, hazlo con h2 (`ssh -p 5812`).

## 3. La demo (unos 3 minutos)

| # | Qué haces | Qué dices | Qué se ve |
| --- | --- | --- | --- |
| 1 | Arranca `ver_portal.sh` en T3 (h1) y T4 (h3), `ver_reglas_r3.sh` en T1 y `ver_incidentes.sh` en T2. | "h1 y h3 son dos usuarios de la intranet. Los dos entran al portal sin problema. En el switch no hay reglas de R3." | T3 y T4: `portal -> 200` cada 2 s. T1: `sin reglas R3`. T2: vacío. |
| 2 | En T5 (h3): `python3 ~/r3_demo/escaneo.py` | "Ahora h3 se comporta como un equipo comprometido: prueba 40 puertos del portal en un segundo, que es lo que hace un escaneo de reconocimiento." | T5: `40 puertos probados; abiertos: []`. |
| 3 | Señala T2. | "Suricata vio el escaneo en el espejo de sw2, el colector lo mandó por TLS mutuo al receptor y R3 decidió bloquear. Fíjense en el tiempo: menos de un segundo de la alerta a la regla verificada." | `escaneo_puertos 192.168.10.3 -> 192.168.10.10 \| bloqueo_verificado (regla_confirmada) \| alerta->regla ~800 ms`. Una segunda línea `sin_bloqueo (mitigacion_activa)` = no duplica la regla. |
| 4 | Señala T1. | "La regla está en sw2, el switch de acceso de h3, no en el borde. Bloquea solo a h3: su puerto (5), su MAC y su IP, y solo hacia el portal." | `sw2: DROP 192.168.10.3 -> 192.168.10.10 \| puerto 5 \| MAC fa:16:3e:e0:26:a7 \| quedan 29 s \| paquetes descartados N`. |
| 5 | Señala T3 y T4. | "h3 ya no llega al portal. h1 sigue funcionando: el bloqueo no afecta a nadie más." | T4 (h3): `portal -> 000`. T3 (h1): `portal -> 200`. |
| 6 | Espera ~30 s. | "El bloqueo es temporal. Si vuelve a atacar dentro de 10 minutos, dura el doble: 60 s y luego 120 s." | T1: la cuenta baja y pasa a `sin reglas R3`. T4: vuelve a `portal -> 200`. |
| 7 | (Opcional) Repite el paso 2. | "Ahora es reincidente." | T1: `quedan 59 s`. |

Detén los scripts con **Ctrl+C** al terminar.

### 3b. «Todos a uno» con bots (opcional, unos 2 minutos)

> **Confirmado el 09/12:** con el portal en 4 × 32, h1 sigue en 200 mientras se bloquea a los bots (C1 33/33, CAP 180/180 y el ensayo de la demo 108/108). Con la configuración anterior del portal (1 worker, 2 hilos), h1 se quedaba sin portal ~60 s. Si alguien vuelve a bajar el portal a 1 × 2, no muestres esta parte en vivo; usa la evidencia.
>
> R3 recuerda a los reincidentes por destino durante 10 min. Si h3 escaneó el portal en el paso 2, en este paso su bloqueo durará 60 s en vez de 30. Explícalo como el escalamiento, o haz esta parte primero.

| # | Qué haces | Qué dices | Qué se ve |
| --- | --- | --- | --- |
| 1 | Deja corriendo `ver_portal.sh` en T3 (h1), `ver_reglas_r3.sh` en T1 y `ver_incidentes.sh` en T2. | "Ahora el ataque no es de un equipo, sino de varios a la vez contra el mismo servidor, como una botnet interna." | T3: `portal -> 200`. T1: `sin reglas R3`. |
| 2 | En T5 (h3) y T6 (h2): `python3 ~/r3_demo/bots.py`, uno tras otro, en menos de 10 s. | "Cada bot manda 40 solicitudes HTTPS en 5 segundos. Una por una parecen normales; lo raro es que dos equipos lo hagan a la vez contra el mismo destino." | Ambos dicen `atacara a las HH:MM:SS` con la misma hora; se sincronizan solos. |
| 3 | Señala T2. | "R3 cuenta conexiones por origen hacia cada destino: un usuario normal abre unas 10 en 10 s. Dos orígenes con 30 o más cada uno es un ataque coordinado." | Dos líneas `ataque_coordinado 192.168.10.2 / .3 -> 192.168.10.10 \| bloqueo_verificado`. |
| 4 | Señala T1. | "Hay una regla por bot, cada una en su puerto de sw2, solo hacia el portal." | `sw2: DROP 192.168.10.2 -> 192.168.10.10 \| puerto 4` y `... 192.168.10.3 ... puerto 5`. |
| 5 | Señala T3. | "h1 nunca fue bloqueado y sigue entrando." | T3: `portal -> 200`. T5/T6: `respondidas N/40` (en el ensayo, 31 y 34: el ataque dura 5 s y la regla llega en ~1 s, así que las primeras solicitudes sí se atienden). |


## 4. Números para mencionar (medidos el 08/12 en el VNRT)

- **Detección**: escaneo de puertos 7/7 (h1, h2, h3 en sw2; h4 en sw3; con la red cargada también). Barrido TCP de hosts 1/1.
- **Falsos positivos**: 0 de 6 corridas de tráfico legítimo y 0 de 1800 conexiones legítimas en la prueba de carga.
- **Tiempo de alerta a regla verificada**: mediana 0,71 s (p95 1,16 s). Con la red cargada, 1,48 s.
- **Capacidad**: 1800 conexiones y picos de 90 alertas/s sin errores. El receptor usó 17 % de CPU (mediana) y 28 MiB de RAM.
- **Umbral**: 20 puertos distintos hacia un destino, o 4 hosts distintos, en 10 s. Con 19 puertos no alerta; con 20 sí.

- **«Todos a uno»** (08/12, 9 corridas en observación y 9 en bloqueo): 5/5 ataques contenidos, 0 bloqueos a legítimos y alerta → regla con mediana de 1,3 s. Escalamiento 30/60/120 s observado. Umbral: 2 orígenes con 30 o más conexiones cada uno en 10 s; un usuario del portal abre 9–10.

Detalle y evidencias: `lab7/lingan/r3/README.md` y `lab7/lingan/r3/informe_R3_todos_a_uno.md`.

## 5. Preguntas probables

- **¿Por qué no bloquean en el gateway o en sw5?** Porque la amenaza es interna: el tráfico de h3 al portal nunca pasa por el borde. Se bloquea en el switch más cercano al origen, y R5 se encarga del perímetro.
- **¿Cómo saben que de verdad es h3 y no alguien que usa su IP?** R3 cruza la IP con la concesión de Kea (o la IP fija de h4/h5), la MAC que vio Suricata y el puerto de ingreso según Floodlight o el espejo dedicado. Si no coinciden, lo registra como `suplantacion_ip_mac` y bloquea el puerto físico real.
- **¿Y si el atacante es un servidor importante?** Las IP de confianza (portal, gateway, red de gestión) nunca se bloquean: la decisión queda como `origen_de_confianza`.
- **¿Qué pasa si se cae el controlador?** R3 no da el bloqueo por hecho: si no puede verificar la regla, la decisión queda como `error_mitigacion` y no como `bloqueo_verificado`.
- **¿Detecta un barrido con ping?** Se registra, pero no bloquea. Además, en esta red cada host solo resuelve por ARP a 3 vecinos (lo limita la política de acceso), así que no llega al umbral de 4 destinos. La capa de acceso ya frena ese barrido. Bajar el umbral a 3 daría falsos positivos: un docente que usa el portal, el LMS y Notas toca 3 destinos.
- **¿Por qué 30 segundos?** Es el primer nivel; reincidir dentro de 10 min lo sube a 60 s y luego a 120 s. Es corto a propósito para no dejar a un usuario fuera por un falso positivo.
- **¿Dónde corre cada cosa?** Suricata y el colector en la VM suricata (espejos GRE de sw2 y sw3, más dos espejos dedicados para h4 y h5); el receptor `sdn-p03-events` en app; las reglas se ponen por la API de Floodlight.

- **¿En qué se diferencia «todos a uno» de R4?** R4 mide volumen (bit/s y paquetes/s) hacia h4 y h5. Los bots mandan solicitudes pequeñas que no llegan a esos umbrales; R3 los reconoce por la coincidencia de varios orígenes contra un destino.
- **¿Y si es una avalancha legítima, por ejemplo todos entrando a la vez a una clase?** Muchos orígenes con pocas conexiones cada uno no cumplen el criterio de 30 por origen. Se probó con 3 usuarios a la vez: 0 decisiones.

## 6. Qué NO hacer

- No uses sudo ni toques la red de gestión.
- No ataques desde h4/h5 para mostrar el corte: no llegan al portal ni siquiera sin bloqueo.
- No escanees h5:8080 para mostrar el corte: tampoco responde sin bloqueo (política de acceso).
- No escanees el puerto 443 del portal ni uses herramientas que manden miles de paquetes; `escaneo.py` usa los puertos 9000–9039.
- No hagas pruebas en sw5 (es de R5).

## 7. Si algo falla

| Síntoma | Qué hacer |
| --- | --- |
| T2 no muestra nada después del escaneo | Revisa en la VM suricata que `sdn-p03-ids` y `sdn-p03-collector` estén `active`. Si h3 tiene un bloqueo vigente, la decisión sale como `mitigacion_activa`. |
| T2 muestra `modo_monitor` | El receptor está en monitor: un compañero con sudo debe correr el cambio a `enforce` de Adrián (`cambiar_modo_r3.py enforce --apply`). Mientras tanto, muestra la detección y explica el modo. |
| El bloqueo dura 60 o 120 s | h3 es reincidente (se ensayó hace menos de 10 min). Explícalo como el escalamiento. |
| Los bots no se bloquean | Revisa que hayan atacado a la misma hora (`atacara a las ...`) y que T2 muestre `ataque_coordinado`. Si dice `correlacion_en_observacion`, «todos a uno» está en observación: muestra la detección y explica el modo. |
| h1 pierde el portal durante los bots | Es el efecto de las conexiones a medias en el portal (sección 5.2 del informe). Explícalo como el hallazgo y su corrección. |
| No hay red o VNRT caído | Muestra la evidencia: `lab7/lingan/r3/e2e_escaneo_real_vnrt-20261208.json`, `ensayo_demo_20261208/` y el resumen de la campaña. |
