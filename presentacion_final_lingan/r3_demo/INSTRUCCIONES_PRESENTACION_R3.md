# Pruebas de R3 en la presentación final: instrucciones paso a paso

**Requerimiento:** R3, detección y bloqueo de amenazas internas.
**Qué se demuestra:** un equipo de adentro que ataca es detectado y bloqueado en su switch de acceso en menos de 2 s, el bloqueo vence solo, y los demás usuarios no se ven afectados.
**Duración:** unos 8 minutos en total (Prueba 1: ~3 min; Prueba 2: ~2 min; Prueba 3: ~3 min). **Si solo hay tiempo para dos, haz la 1 y la 3** (escaneo completo y «todos a uno» con el usuario de control).
**Esquema de cada prueba (para el slide):** qué entra → quién decide → qué cambia → qué se verá en pantalla.
> **Reparto acordado el 10/12 para la presentación:** se presentan la **Prueba 1** (escaneo, la hace el compañero, con su guía propia [`GUIA_ESCANEO_PRESENTACION.md`](GUIA_ESCANEO_PRESENTACION.md), que agrega la verificación IP–MAC–puerto con `ver_identidad.sh` en la terminal **T8**) y la **Prueba 3** («todos a uno», la hace Luis), en ese orden y con las mismas terminales. La Prueba 2 (unitarias) queda de respaldo por si preguntan cómo se prueba el validador.

**Ensayado completo:** 09/12/2026 a las 14:22 UTC, con los mismos comandos de esta guía. Los resultados esperados que aparecen abajo son los de ese ensayo.

---

## 0. Cómo funciona, en 30 segundos (para entender lo que vas a mostrar)

1. **Suricata** (VM `suricata`) recibe una copia del tráfico de sw2 y sw3 por espejo GRE y genera una alerta cuando ve un ataque.
2. El **colector** envía la alerta por TLS mutuo al **receptor R3** (`sdn-p03-events`, en la VM `app`).
3. R3 confirma quién es el atacante (IP, MAC y puerto del switch), decide y **pide a Floodlight una regla DROP** en el switch de acceso del atacante (sw2 para h1, h2 y h3).
4. La regla bloquea **solo** a ese equipo y **solo** hacia el servidor atacado. Dura 30 s; si el mismo equipo reincide en 10 min, dura 60 s y luego 120 s.

Las tres pruebas:

| Prueba | Ataque | Desde | Criterio de R3 |
| --- | --- | --- | --- |
| **1. Escaneo de puertos** | 40 puertos del portal en 1 s | h3 | 20 puertos distintos hacia un destino en 10 s |
| **2. Validador IP–MAC–puerto** | Datos sintéticos (pruebas unitarias, sin tocar la red) | PC | El origen solo es verificable si IP, MAC, puerto y ubicación reciente coinciden; si no, R3 no bloquea |
| **3. «Todos a uno»** | 80 solicitudes HTTPS al portal en 10 s, desde dos equipos a la vez | h2 y h3 | 2 orígenes o más, con 30 conexiones o más cada uno, hacia el mismo destino en 10 s |

En las pruebas 1 y 3, **h1 es el usuario normal**: consulta el portal cada 2 s y debe seguir respondiendo 200 todo el tiempo.

---

## 1. Antes del día de la presentación (opcional)

Si quieres repetir el ensayo completo sin público, desde Git Bash en tu PC:

```bash
bash ~/Desktop/PROYECTOSDN/lab7/lingan/r3/ensayar_demo.sh
```

Tarda ~4 minutos y guarda lo que habría mostrado cada terminal en `lab7/lingan/r3/ensayo_demo_<fecha>/`. **No lo corras en los 15 minutos previos a la presentación** (ver la advertencia del paso 2.4).

---

## 2. El día de la presentación: chequeo previo (10 minutos antes, sin público)

### 2.1 Chequeo general (1 minuto, solo lectura)

En PowerShell, en tu PC:

```powershell
$env:PYTHONIOENCODING="utf-8"; python C:\Users\ASUS\Desktop\PROYECTOSDN\lab7\lingan\verificar_antes_demo.py
```

Revisa la última línea:

- **`TODO OK`**: todo listo.
- **`HAY AVISOS`**: lee qué fila dice `AVISO`.
  - `h4: reloj` o `h5: reloj` (NTP no sincronizado) son normales y no afectan a R3.
  - `app: CPU` con steal alto significa que la VM `app` está lenta. La demo funciona igual, pero los tiempos pueden subir a 1–2 s.
- **Alguna `FALLA`**: ve a la sección 10, «Si algo falla».

Lo importante para R3 son estas filas, que deben estar en `OK`:

- `R3: modo` → `enforce; «todos a uno» en bloqueo`
- `R3: reglas activas` → `sw2 0, sw3 0`
- `h1: portal`, `h2: portal` y `h3: portal` → `formulario 200`
- `Floodlight` → `5/5 switches conectados`

### 2.2 Suricata activa

```powershell
ssh -p 5808 ubuntu@10.20.12.231 'systemctl is-active sdn-p03-ids sdn-p03-collector'
```

Debe responder `active` dos veces.

### 2.3 Si el portal no responde

Si `h1: portal` sale en FALLA, el portal está caído (ya pasó una vez por una actualización automática de MySQL). Un compañero con sudo en `app` debe correr:

```bash
sudo systemctl restart sdn-portal sdn-r1
```

Luego repite el chequeo del paso 2.1.

### 2.4 ⚠️ No ataques con h2 ni con h3 en los 10 minutos previos

R3 recuerda durante 10 minutos a los equipos que bloqueó. Si ensayas antes, en la presentación el bloqueo durará 60 o 120 s en vez de 30 s. Si necesitas probar algo justo antes, usa solo `verificar_antes_demo.py`, que no ataca.

---

## 3. Abrir las terminales (antes de que entre el público)

Abre **6 ventanas de PowerShell** (o 6 pestañas de Windows Terminal). En cada una, escribe el comando de entrada. Todas entran con tu llave SSH, **sin contraseña y sin sudo**.

| Terminal | Rol | Comando de entrada |
| --- | --- | --- |
| **T1** | Controlador: ver las reglas de R3 en los switches | `ssh -p 5800 ubuntu@10.20.12.231` |
| **T2** | App: ver las decisiones del receptor R3 | `ssh -p 5810 ubuntu@10.20.12.231` |
| **T3** | h1, el usuario normal: consultar el portal | `ssh -p 5811 ubuntu@10.20.12.231` |
| **T4** | h3, el atacante: consultar el portal | `ssh -p 5813 ubuntu@10.20.12.231` |
| **T5** | h3, el atacante: lanzar los ataques | `ssh -p 5813 ubuntu@10.20.12.231` |
| **T6** | h2, el segundo bot (solo Prueba 3) | `ssh -p 5812 ubuntu@10.20.12.231` |
| **T7** | Tu PC: pruebas unitarias (Prueba 2, de respaldo) | Ninguno: PowerShell local, en `C:\Users\ASUS\Desktop\PROYECTOSDN` |
| **T8** | App: verificación IP–MAC–puerto (Prueba 1, compañero) | `ssh -p 5810 ubuntu@10.20.12.231`, y dejar escrito `~/r3_demo/ver_identidad.sh` |

**Cómo ordenarlas en la pantalla:**

```text
┌──────────────────────┬──────────────────────┐
│ T3 · h1 (normal)     │ T4 · h3 (atacante)   │   ← arriba: el contraste
├──────────────────────┼──────────────────────┤
│ T1 · reglas en sw2   │ T2 · decisiones R3   │   ← abajo: la evidencia
├──────────────────────┴──────────────────────┤
│ T5 · h3 ataque       │ T6 · h2 bot          │   ← pequeñas
└─────────────────────────────────────────────┘
```

Sube el tamaño de letra (Ctrl + rueda del mouse) para que se lea en el proyector.

**Deja escritos, sin presionar Enter todavía:**

- En **T5**: `python3 ~/r3_demo/escaneo.py`
- En **T6**: `python3 ~/r3_demo/bots.py`

---

## 4. Prueba 1: escaneo de puertos desde h3 (~3 minutos)

### Paso 1. Arrancar los monitores

Presiona Enter en cada uno:

| Terminal | Comando |
| --- | --- |
| T1 | `~/r3_demo/ver_reglas_r3.sh` |
| T2 | `~/r3_demo/ver_incidentes.sh` |
| T3 | `~/r3_demo/ver_portal.sh` |
| T4 | `~/r3_demo/ver_portal.sh` |

**Qué se ve:**

- T3 y T4: `portal -> 200` cada 2 s.
- T1: `sw2: sin reglas R3` y `sw3: sin reglas R3`, cada ~3 s.
- T2: vacío. Solo muestra decisiones nuevas.

> **Qué decir:** «h1 y h3 son dos usuarios de la intranet. Los dos entran al portal sin problema y en los switches no hay ninguna regla de R3.»

### Paso 2. Lanzar el escaneo

En **T5**, presiona Enter en `python3 ~/r3_demo/escaneo.py`.

**Qué se ve en T5:**

```text
14:22:53 escaneando 192.168.10.10 puertos 9000-9039 ...
14:22:54 40 puertos probados; abiertos: []
```

> **Qué decir:** «Ahora h3 actúa como un equipo comprometido: prueba 40 puertos del portal en un segundo. Es lo que hace un atacante para reconocer qué servicios hay. Usa los puertos 9000 a 9039, así que no toca el servicio real del portal.»

### Paso 3. Señalar T2: la decisión

**Qué aparece en T2** (en 1–2 s):

```text
14:22:53 inc c887d0 | escaneo_puertos 192.168.10.3 -> 192.168.10.10 | bloqueo_verificado (regla_confirmada)  | alerta->regla 307 ms
14:22:53 inc 3eda42 | escaneo_puertos 192.168.10.3 -> 192.168.10.10 | sin_bloqueo (mitigacion_activa)
```

> **Qué decir:** «Suricata vio el escaneo en el espejo de sw2, el colector lo mandó por TLS mutuo al receptor y R3 decidió bloquear. Pasaron 307 milisegundos desde la alerta hasta la regla verificada en el switch. La segunda línea es una alerta repetida del mismo escaneo: como ya hay un bloqueo, R3 no duplica la regla.»

### Paso 4. Señalar T1: la regla

**Qué aparece en T1:**

```text
sw2: DROP 192.168.10.3 -> 192.168.10.10 | puerto 5 | MAC fa:16:3e:e0:26:a7 | quedan 30 s | paquetes descartados 50
```

> **Qué decir:** «La regla está en sw2, el switch de acceso de h3, y no en el borde de la red. Bloquea solo a h3, por su puerto, su MAC y su IP, y solo hacia el portal. Fíjense en el contador: baja de 30 hacia 0.»

### Paso 5. Señalar T3 y T4: el contraste

**Qué se ve:**

- T4 (h3): `portal -> 000`, es decir, sin respuesta.
- T3 (h1): sigue en `portal -> 200`.

> **Qué decir:** «h3 ya no llega al portal. h1 sigue entrando normal: el bloqueo no afecta a nadie más. Esa es la continuidad del servicio para los demás usuarios.»

### Paso 6. Esperar a que venza (~30 s)

Mientras esperas, puedes explicar el escalamiento.

**Qué se ve:**

- T1: `quedan N s` baja de 3 en 3 hasta `sw2: sin reglas R3`.
- T4: vuelve a `portal -> 200`. En el ensayo, h3 estuvo 28 s sin portal.

> **Qué decir:** «El bloqueo es temporal, para no dejar a nadie afuera por un falso positivo. Si el mismo equipo reincide en 10 minutos, dura 60 s, y la tercera vez 120 s. Lo van a ver en la Prueba 3.»

---

## 5. Prueba 2: validador del vínculo IP–MAC–puerto (~2 minutos)

**Para qué:** mostrar que R3 **solo bloquea a un origen que puede verificar**. Antes de poner una regla, R3 comprueba dos cosas:

1. **IP, MAC y puerto** coinciden con la concesión de Kea o con el inventario (`check_binding`).
2. Floodlight ubica esa MAC en **un solo punto**, en el switch y puerto del inventario, y con una **ubicación reciente** (`verified_port`). La antigüedad máxima (`device_max_age_s`) es el cambio de A3: antes eran 300 s, y en el perfil G2 son 3600 s.

Si algo no coincide, R3 registra la alerta y **se abstiene de bloquear** (`identidad_no_verificada`), para no cortar a un inocente.

**Flujo del slide:** identidad observada → comparación con el inventario o la concesión de Kea → verificación de la ubicación en el switch → origen verificable (bloqueo) o decisión sin bloqueo.

Se hace con **pruebas unitarias con datos sintéticos**: no toca la red ni Floodlight, y se puede hacer mientras vence la regla de la Prueba 1. El código probado es el mismo que corre en `app` (mismo hash de `r3_access.py`, `r3_general.py` y `floodlight.py`).

### Paso 1. Las 5 unitarias del vínculo IP–MAC–puerto (de Adrián)

En **T7** (PowerShell de tu PC):

```powershell
cd C:\Users\ASUS\Desktop\PROYECTOSDN\sdn-r3; python -m unittest -v test_binding
```

**Qué se ve:** 5 líneas `ok` y `Ran 5 tests ... OK`:

| Prueba | Caso |
| --- | --- |
| `test_correct_binding` | IP, MAC y puerto coinciden → vínculo válido |
| `test_wrong_ip` | IP distinta a la concesión → no válido |
| `test_wrong_mac` | MAC distinta → no válido |
| `test_wrong_port` | el puerto no corresponde → rechazado |
| `test_unknown_port_is_not_verifiable` | falta el puerto observado → no verificable |

> **Qué decir:** «Primero, la identidad. Si la IP, la MAC y el puerto coinciden con la concesión de Kea, el origen es válido. Si alguno no coincide o falta el puerto, no se considera verificado.»

### Paso 2. Las 6 unitarias de la ubicación en el switch (cambio de A3)

En **T7**:

```powershell
cd C:\Users\ASUS\Desktop\PROYECTOSDN\lab7\lingan\r3\pruebas; python -m unittest -v test_ubicacion_r3
```

**Qué se ve:** cada prueba con su descripción en español y `ok`, y al final `Ran 6 tests ... OK`:

```text
Visto hace 60 s en sw2 puerto 5, como dice el inventario: origen verificable. ... ok
La misma ubicación, pero vista hace 2 h (más de 3600 s): R3 no bloquea. ... ok
Visto hace 900 s: vencida con 300 s (antes de A3); reciente con 3600 s (perfil G2). ... ok
Floodlight ubica la MAC en dos puntos a la vez: ubicación ambigua, sin bloqueo. ... ok
La MAC aparece en el puerto 4 de sw2 y el inventario dice 5: sin bloqueo. ... ok
Floodlight no tiene la MAC (falta el puerto observado): sin bloqueo. ... ok
```

Explica **dos salidas** en pantalla:

- **La primera** (ubicación reciente y coincidente):
  > **Qué decir:** «Aquí la IP, la MAC y el puerto coinciden, y Floodlight vio al equipo hace un minuto en ese mismo puerto. El origen es verificable y R3 puede bloquear.»
- **La cuarta** (ubicación ambigua) **o la segunda** (ubicación vencida):
  > **Qué decir:** «Aquí la ubicación es ambigua, o es demasiado vieja para confiar en ella. R3 se abstiene de bloquear: prefiere dejar pasar una alerta antes que cortar a un usuario equivocado.»

Si preguntan por la tercera:

> **Qué decir:** «Con reglas proactivas, Floodlight solo renueva la ubicación cuando le llega un paquete del host, como un ARP. Con el límite antiguo de 300 s, un atacante real quedaba sin bloquear. Lo subimos a 3600 s, que es el tiempo en que Floodlight retira un equipo inactivo, sin quitar ninguna de las otras comprobaciones.»

> 💡 También se puede correr contra el código desplegado en `app`, desde T2 después de Ctrl+C: `cd ~/r3_demo && R3_SRC=/opt/sdn-p03 python3 -m unittest -v test_ubicacion_r3` (6/6 OK el 09/12).

---

## 6. Prueba 3: «todos a uno» con dos bots y usuario de control (~3 minutos)

Deja corriendo T1, T2, T3 y T4 tal como quedaron. Si usaste T2 para las unitarias en `app`, vuelve a arrancar ahí `~/r3_demo/ver_incidentes.sh`.

### Paso 1. Presentar el ataque

> **Qué decir:** «Ahora el ataque no viene de un equipo sino de varios a la vez contra el mismo servidor, como una botnet interna. Cada bot manda 80 solicitudes HTTPS normales al portal en 10 segundos. Vista sola, cada conexión parece legítima; lo sospechoso es que dos equipos lo hagan a la vez contra el mismo destino.»

### Paso 2. Lanzar los dos bots, uno inmediatamente después del otro

1. En **T5** (h3): escribe `python3 ~/r3_demo/bots.py` y presiona Enter.
2. En **T6** (h2): presiona Enter en `python3 ~/r3_demo/bots.py`. Hazlo en los 2–3 segundos siguientes.

Los bots no atacan al instante. Cada uno espera al siguiente segundo múltiplo de 20 del reloj (:00, :20 o :40), con al menos 5 s de margen, para que los dos ataquen exactamente a la vez. Esto se ve así:

```text
T5: 14:23:45 h3 atacara a las 14:24:00
T6: 14:23:47 h2 atacara a las 14:24:00
```

> ✅ **Comprueba que los dos digan la misma hora.** Si dicen horas distintas (por ejemplo, :20 y :40), presiona Ctrl+C en el que tiene la hora más temprana y vuelve a lanzarlo enseguida. Así toma la misma hora que el otro.

La espera es de 5 a 25 s. Úsala para hablar:

> **Qué decir:** «Los dos bots se sincronizan con el reloj de la red para atacar en el mismo segundo.»

### Paso 3. Señalar T2: el ataque coordinado

Aparece unos 2 s después de la hora del ataque:

```text
14:24:02 inc fb45eb | ataque_coordinado 192.168.10.2 -> 192.168.10.10 | bloqueo_verificado (regla_confirmada)  | alerta->regla 925 ms
14:24:02 inc fb45eb | ataque_coordinado 192.168.10.3 -> 192.168.10.10 | bloqueo_verificado (regla_confirmada)  | alerta->regla 1383 ms
```

> **Qué decir:** «R3 cuenta las conexiones de cada origen hacia cada destino. Un usuario normal del portal abre unas 10 en 10 segundos. Dos equipos con 30 o más cada uno contra el mismo servidor es un ataque coordinado. Fíjense en el número `inc`: es el mismo en las dos líneas. Es **un solo incidente** con una decisión por participante, y R3 verificó la identidad de cada uno antes de bloquearlo, en poco más de un segundo.»

### Paso 4. Señalar T1: una regla por bot

```text
sw2: DROP 192.168.10.2 -> 192.168.10.10 | puerto 4 | MAC fa:16:3e:a1:30:9f | quedan 30 s | ...
sw2: DROP 192.168.10.3 -> 192.168.10.10 | puerto 5 | MAC fa:16:3e:e0:26:a7 | quedan 57 s | ...
```

> **Qué decir:** «Hay una regla por bot, cada una en su puerto de sw2. h2 recibe 30 segundos. h3 recibe 60 porque es reincidente: ya lo habíamos bloqueado por el escaneo hace unos minutos. Ese es el escalamiento.»

### Paso 5. Señalar T3, T5 y T6: el resultado

- T3 (h1): **sigue en `portal -> 200`**. En el ensayo fueron 108 de 108 consultas en toda la demo.
- T5 y T6: `respondidas 30–50/80` en cada uno (el número exacto varía según lo rápido que entre la regla).

> **Qué decir:** «h1 nunca fue bloqueado y siguió entrando al portal durante todo el ataque. A los bots se les atendieron las primeras solicitudes, las de antes de que llegara la regla, y el resto se descartó en el switch.»

### Paso 6. Cierre

Espera a que T1 muestre `sw2: sin reglas R3` (~60 s, por la regla de h3). Luego detén todos los scripts con **Ctrl+C** en cada terminal.

> **Qué decir:** «Las reglas vencieron solas y la red quedó como al inicio.»

---

## 7. Números para mencionar si preguntan

| Qué | Valor | Origen |
| --- | --- | --- |
| Escaneos detectados | 7/7 (h1, h2, h3 en sw2; h4 en sw3; también con la red cargada) | Campaña del 08/12 |
| Falsos positivos | 0 de 6 corridas legítimas; 0 de 1800 conexiones legítimas | Campaña del 08/12 |
| Alerta → regla verificada (escaneo) | Mediana 0,71 s (p95 1,16 s); 1,48 s con la red cargada | Campaña del 08/12 |
| «Todos a uno» | 5/5 ataques contenidos, 0 bloqueos a legítimos, mediana 1,3 s | Campaña del 08/12 |
| Con el portal real (4 workers × 32 hilos) | h1 33/33 y 180/180 durante el bloqueo de los bots | 09/12 |
| Capacidad del receptor | 1800 conexiones y picos de 90 alertas/s; 17 % de CPU y 28 MiB de RAM | 08/12 |
| Ensayo completo de esta demo | Escaneo 307 ms; bots 925 y 1383 ms; h1 108/108 | 09/12, 14:22 UTC |

---

## 8. Preguntas probables y respuesta corta

- **¿Por qué bloquean en sw2 y no en el gateway?** Porque la amenaza es interna: el tráfico de h3 al portal nunca pasa por el borde. Se corta en el switch más cercano al origen. El perímetro le toca a R5.
- **¿Cómo saben que es h3 y no alguien que usa su IP?** R3 cruza la IP con la concesión de Kea DHCP, la MAC que vio Suricata y el puerto según Floodlight. Si no coinciden, lo registra como `suplantacion_ip_mac` y bloquea el puerto físico real.
- **¿Y si el que ataca es un servidor importante?** Las IP de confianza (portal, gateway, red de gestión) nunca se bloquean; la decisión queda como `origen_de_confianza`.
- **¿Qué pasa si se cae el controlador?** R3 no da el bloqueo por hecho: si no puede verificar la regla, la decisión queda como `error_mitigacion`.
- **¿Por qué solo 30 segundos?** Es el primer nivel; con reincidencia sube a 60 s y 120 s. Es corto a propósito para que un falso positivo no deje a nadie fuera mucho tiempo.
- **¿En qué se diferencia de R4?** R4 mide volumen (bit/s, paquetes/s) hacia h4 y h5. Los bots mandan solicitudes pequeñas que no llegan a esos umbrales; R3 los reconoce por la coincidencia de varios orígenes contra un mismo destino.
- **¿Y si todos entran a la vez a una clase?** Muchos usuarios con pocas conexiones cada uno no cumplen el criterio de 30 por origen. Se probó con 3 usuarios a la vez: 0 decisiones.

---

## 9. Qué NO hacer

- No uses sudo ni toques la red de gestión.
- No ataques desde h4 ni h5: no llegan al portal ni siquiera sin bloqueo, y no se vería el corte.
- No escanees el puerto 443 del portal ni uses nmap u otras herramientas que manden miles de paquetes. Usa solo `escaneo.py` y `bots.py`.
- No hagas pruebas en sw5: es de R5.
- No ensayes con h2 ni con h3 en los 10 minutos previos.

---

## 10. Si algo falla durante la presentación

| Qué pasa | Qué hacer |
| --- | --- |
| T2 no muestra nada después del escaneo | Revisa el paso 2.2 (Suricata). Si h3 ya tenía un bloqueo vigente, la decisión sale como `mitigacion_activa` y no se crea otra regla. |
| T2 dice `modo_monitor` | R3 está en modo observación. Muestra la detección y explica que en producción está en `enforce`; un compañero con sudo puede cambiarlo con el script de Adrián. |
| El bloqueo dura 60 o 120 s en la Prueba 1 | h3 es reincidente (alguien atacó en los últimos 10 min). Preséntalo como el escalamiento. |
| Los bots dicen horas distintas | Ctrl+C en el que tiene la hora más temprana y vuelve a lanzarlo (paso 6.2). |
| T2 dice `correlacion_en_observacion` | «Todos a uno» está en observación: muestra la detección y explica el modo. |
| h1 pierde el portal durante los bots | El portal volvió a la configuración antigua (1 worker × 2 hilos). Explícalo como el hallazgo de la sección 5.2 del informe y su corrección. |
| T3/T4 muestran `000` antes de atacar | El portal está caído: ver el paso 2.3. |
| No hay red o el VNRT está caído | Muestra la evidencia grabada: `lab7/lingan/r3/ensayo_demo_20261209_1422/` (lo que mostró cada terminal en el ensayo) y `campana_fanin_20261209_portal4x32_b/RESULTADO.md`. |

---

**Archivos de referencia** (repo del grupo, rama `lab7/lingan`):

- Scripts de la demo: `lab7/lingan/r3/demo/` (`escaneo.py`, `bots.py`, `ver_portal.sh`, `ver_reglas_r3.sh`, `ver_incidentes.sh`)
- Ensayo automático: `lab7/lingan/r3/ensayar_demo.sh`
- Chequeo previo: `lab7/lingan/verificar_antes_demo.py`
- Guion corto anterior: `lab7/lingan/r3/demo/GUIA_DEMO_R3.md`
