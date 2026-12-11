# Demo de R3, parte 1: escaneo de puertos y recuperación

**Quién:** el compañero que presenta el escaneo. La parte 2 («todos a uno») la presenta Luis justo después, **con las mismas terminales abiertas**.
**Duración:** unos 3 minutos.
**Ensayado:** 09/12/2026, 14:22 UTC. Las salidas de esta guía son las reales de ese ensayo.

---

## 1. Qué vas a mostrar

Un equipo de adentro (**h3**) escanea los puertos del portal. Vas a seguir el recorrido completo, en este orden:

```text
① alerta de Suricata → ② incidente en app → ③ verificación IP–MAC–puerto → ④ DROP en sw2 → ⑤ recuperación al vencer
```

Qué es cada paso:

1. **Alerta de Suricata.** La VM `suricata` recibe una copia del tráfico de sw2 por un espejo. Ve que h3 prueba 40 puertos distintos del portal en 1 s (el umbral es 20 en 10 s) y genera una alerta.
2. **Incidente en app.** El colector manda la alerta por TLS mutuo al receptor R3 (`sdn-p03-events`, en la VM `app`). R3 abre un incidente con un ID.
3. **Verificación IP–MAC–puerto.** Antes de bloquear, R3 comprueba que el atacante es quien dice ser, cruzando tres fuentes:
   - la **concesión de Kea**, que da la IP → MAC;
   - el **inventario de R3**, que da la MAC → switch y puerto esperados;
   - **Floodlight**, que dice dónde ve realmente a esa MAC y hace cuánto.

   Si las tres coinciden, el origen es verificable y R3 sabe **a qué puerto aplicar el bloqueo**. Si no coinciden, no bloquea, para no cortar a un inocente.
4. **DROP en sw2.** R3 pide a Floodlight una regla en el switch de acceso de h3: solo para su puerto, su MAC y su IP, y solo hacia el portal.
5. **Recuperación.** La regla dura 30 s y vence sola. h3 vuelve a entrar al portal.

Durante todo el ataque, **h1** (usuario normal) sigue entrando al portal: eso demuestra que no se afecta a nadie más.

---

## 2. Antes de empezar (lo prepara Luis, sin público)

Todo se corre **desde la PC de Luis**, que es la que tiene la llave SSH para entrar a las VMs. No hace falta contraseña ni sudo.

Luis deja abiertas estas terminales, ya conectadas (los números son los mismos de `INSTRUCCIONES_PRESENTACION_R3.md`; T6 y T7 son de la parte de Luis):

| Terminal | Máquina | Para qué | Comando que ya está corriendo o escrito |
| --- | --- | --- | --- |
| **T1** | controlador | Ver las reglas de R3 en sw2 | `~/r3_demo/ver_reglas_r3.sh` (corriendo) |
| **T2** | app | Ver los incidentes de R3 | `~/r3_demo/ver_incidentes.sh` (corriendo) |
| **T3** | h1 | Usuario normal consultando el portal | `~/r3_demo/ver_portal.sh` (corriendo) |
| **T4** | h3 | El atacante consultando el portal | `~/r3_demo/ver_portal.sh` (corriendo) |
| **T5** | h3 | **Tu terminal de ataque** | `python3 ~/r3_demo/escaneo.py` (escrito, **sin Enter**) |
| **T8** | app | **Tu terminal de identidad** | `~/r3_demo/ver_identidad.sh` (escrito, **sin Enter**) |

Lo que se ve antes de empezar:

- T3 y T4: `portal -> 200` cada 2 s.
- T1: `sw2: sin reglas R3`.
- T2: vacía.

**Tú solo vas a presionar Enter en dos terminales: T5 y T8.** El resto es señalar y explicar.

---

## 3. La demo, paso a paso

### Paso 1. Presentar el escenario (señala T3, T4 y T1)

> **Qué decir:** «h1 y h3 son dos usuarios de la intranet, conectados a sw2. Los dos entran al portal sin problema. En el switch no hay ninguna regla de R3.»

### Paso 2. Lanzar el escaneo (Enter en T5)

En **T5** sale:

```text
14:22:53 escaneando 192.168.10.10 puertos 9000-9039 ...
14:22:54 40 puertos probados; abiertos: []
```

> **Qué decir:** «Ahora h3 se comporta como un equipo comprometido: prueba 40 puertos del portal en un segundo. Es el reconocimiento típico antes de un ataque.»

### Paso 3. ① y ② Alerta e incidente (señala T2)

En 1 o 2 segundos aparece en **T2**:

```text
14:22:53 inc c887d0 | escaneo_puertos 192.168.10.3 -> 192.168.10.10 | bloqueo_verificado (regla_confirmada)  | alerta->regla 307 ms
14:22:53 inc 3eda42 | escaneo_puertos 192.168.10.3 -> 192.168.10.10 | sin_bloqueo (mitigacion_activa)
```

Cómo leerlo:

- `inc c887d0`: el ID del incidente. En tu demo saldrá otro número.
- `escaneo_puertos 192.168.10.3 -> 192.168.10.10`: la amenaza, quién ataca (h3) y a quién (el portal).
- `bloqueo_verificado (regla_confirmada)`: R3 bloqueó y comprobó que la regla quedó instalada en el switch.
- `alerta->regla 307 ms`: el tiempo desde la alerta de Suricata hasta la regla verificada.
- La segunda línea es una alerta repetida del mismo escaneo. Como ya hay bloqueo, R3 no duplica la regla (`mitigacion_activa`).

> **Qué decir:** «Suricata vio el escaneo en el espejo de sw2 y generó la alerta. El colector la mandó por TLS mutuo al receptor R3, en la VM app, que abrió este incidente. Desde la alerta hasta la regla verificada pasaron unos 300 milisegundos. Pero antes de bloquear, R3 tuvo que responder una pregunta: ¿en qué puerto está realmente este atacante?»

### Paso 4. ③ Verificación IP–MAC–puerto (Enter en T8)

En **T8** sale:

```text
Vinculo IP-MAC-puerto de 192.168.10.3, segun las fuentes de R3:

  1. Kea (concesion DHCP):     192.168.10.3 -> MAC fa:16:3e:e0:26:a7 (h3)
  2. Inventario de R3:         MAC fa:16:3e:e0:26:a7 -> sw2 puerto 5
  3. Floodlight (Device Mgr):  MAC fa:16:3e:e0:26:a7 en sw2 puerto 5, visto hace 18 s (limite 3600 s)

  => ORIGEN VERIFICABLE: si 192.168.10.3 ataca, R3 pone el DROP en sw2, puerto 5, con MAC fa:16:3e:e0:26:a7.
```

> **Qué decir:** «Estas son las tres fuentes que R3 consulta. Kea dice que la IP 192.168.10.3 se le entregó a esta MAC. El inventario dice que esa MAC debe estar en sw2, puerto 5. Y Floodlight confirma que hace unos segundos la vio justo ahí. Las tres coinciden, así que el origen es verificable y R3 sabe exactamente dónde cortar. Si no coincidieran, por ejemplo si alguien usara la IP de h3 desde otro puerto, R3 no bloquearía a ciegas: lo registraría como identidad no verificada o como suplantación.»

> Este script es de solo lectura: muestra lo que R3 consulta, no cambia nada.

### Paso 5. ④ El DROP en el switch (señala T1)

En **T1** se ve:

```text
sw2: DROP 192.168.10.3 -> 192.168.10.10 | puerto 5 | MAC fa:16:3e:e0:26:a7 | quedan 30 s | paquetes descartados 50
```

> **Qué decir:** «Esta es la regla. Fíjense en que el puerto 5 y la MAC son los mismos que acabamos de verificar. Está en sw2, el switch de acceso de h3, y no en el borde de la red, porque el ataque es interno. Bloquea solo a h3, y solo hacia el portal. El contador `quedan` baja hasta cero.»

Luego señala **T4 y T3**:

- T4 (h3): `portal -> 000`, sin respuesta.
- T3 (h1): sigue en `portal -> 200`.

> **Qué decir:** «h3 ya no llega al portal, y h1 sigue entrando normal. El bloqueo no afecta a nadie más.»

### Paso 6. ⑤ Recuperación (espera unos 30 s)

Mientras esperas:

> **Qué decir:** «El bloqueo es temporal, para que un falso positivo no deje a nadie afuera mucho tiempo. Si el mismo equipo reincide en 10 minutos, dura 60 s, y la siguiente vez 120 s. Lo van a ver en la parte de Luis.»

Qué se ve:

- **T1**: la cuenta baja de 3 en 3 hasta `sw2: sin reglas R3`.
- **T4**: vuelve a `portal -> 200`. En el ensayo fueron 28 s sin portal.

> **Qué decir:** «La regla venció sola y h3 recuperó el acceso. Ahora Luis va a mostrar un ataque coordinado de varios equipos.»

**No cierres nada ni presiones Ctrl+C:** Luis usa las mismas terminales.

---

## 4. Si algo sale distinto

| Qué pasa | Qué hacer o decir |
| --- | --- |
| T2 no muestra nada a los 5 s | Repite el Enter en T5 una vez. Si sigue vacío, muestra la evidencia del ensayo (último punto de esta tabla). |
| En T2 dice `sin_bloqueo (mitigacion_activa)` y no hay línea `bloqueo_verificado` | h3 ya tenía un bloqueo vigente de una prueba anterior. Señala la regla que ya existe en T1. |
| La regla dice `quedan 60 s` o `120 s` | h3 es reincidente (alguien lo probó hace menos de 10 min). Di: «es el escalamiento». |
| T8 dice `NO VERIFICABLE` | Floodlight todavía no ha visto a h3 o lo vio en otro sitio. Explícalo como el caso en que R3 se abstiene de bloquear. |
| T4 nunca pasa a `000` | Mira T2: si dice `modo_monitor`, R3 está en observación. Muestra la detección y explica el modo. |
| No hay red o el VNRT está caído | Abre la evidencia del ensayo: `lab7/lingan/r3/ensayo_demo_20261209_1422/`, donde `T2_incidentes_app.log`, `T1_reglas_ctl.log` y `T4_portal_h3.log` muestran el mismo recorrido. |

---

## 5. Preguntas que te pueden hacer

- **¿Por qué no bloquean en el gateway?** Porque el tráfico de h3 al portal nunca pasa por el borde: el ataque es interno. Se corta en el switch más cercano al origen. El perímetro le toca a R5.
- **¿Y si alguien falsifica la IP de h3?** El puerto y la MAC no coincidirían con lo que dicen Kea y Floodlight. R3 lo registra como `suplantacion_ip_mac` y bloquea el puerto físico real desde donde salió el tráfico, no a h3.
- **¿Por qué el umbral es 20 puertos?** Un usuario normal usa 1 o 2 puertos de un servidor. Con 19 no alerta y con 20 sí; se probó en el VNRT con 0 falsos positivos.
- **¿Qué tan rápido es?** En las pruebas, la mediana de alerta → regla verificada fue 0,71 s (p95 1,16 s), y 1,48 s con la red cargada. Hubo 7 de 7 escaneos detectados.
- **¿Qué pasa si se cae el controlador?** R3 no da el bloqueo por hecho: si no puede verificar la regla, la decisión queda como `error_mitigacion`.
