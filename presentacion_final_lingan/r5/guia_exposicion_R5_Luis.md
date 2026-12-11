# Guía de exposición – Pruebas de R5 (Luis Lingán)

**Laboratorio 7 · TEL354 · Grupo 2**

**Lo que me toca:**
1. **Bloqueo en vivo** de la IP atacante `203.0.113.2`: ataque → alerta → decisión → regla DROP en sw5 → incidente.
2. **Tráfico legítimo sin bloqueo:** el docente sigue usando el LMS mientras el atacante está bloqueado.
3. **Prueba 3 (R5-03):** una IP de confianza queda protegida aunque su red esté en la lista negra.
4. **Recuperación y métricas:** el bloqueo vence solo y se leen los tiempos en milisegundos.

**Duración aproximada:** 7–8 minutos.

---

## 0. Conceptos para explicar con palabras simples

- **sw5** es la *puerta de entrada* de la red: todo lo que viene de "internet" pasa por ahí. Por defecto **no deja entrar a nadie de afuera**.
- **203.0.113.2** es un *atacante de mentira* que creamos nosotros. Vive en un espacio aislado dentro de gw (`g2-p03-exterior`) que hace de "internet de prueba". El rango 203.0.113.x está reservado para pruebas (RFC 5737), así que no es una persona real.
- **`demo_path.py`** abre una *puerta temporal*: deja pasar solo a 203.0.113.2 y solo hacia el servidor de prueba de h5 (puerto 8080). Sin esa puerta no habría ataque que detectar.
- **Suricata (el IDS)** ve el tráfico y genera **alertas**. No bloquea; solo avisa.
- **R5** lee la alerta, mira su **severidad** y decide:
  - **Severidad 1:** bloqueo inmediato.
  - **Severidad 2:** bloqueo si hay 3 alertas en 60 s; antes de eso, solo vigilancia.
  - **Severidad 3:** solo se registra.
- Si decide bloquear, R5 le pide a **Floodlight** que instale una regla **DROP** en **sw5**. La regla dura **300 s** y queda **registrado un incidente**.
- La regla DROP de R5 tiene **prioridad 32000**, mucho más alta que los permisos de la puerta temporal (1501). Por eso el DROP gana aunque la puerta siga abierta.
- **Frase resumen:**
  > "La IP 203.0.113.2 tiene acceso a la red. Cuando Suricata detecta un comportamiento sospechoso genera una alerta, R5 la evalúa según su severidad y, si corresponde, instala una regla DROP en el switch de borde sw5. Desde ese momento se descartan solo los paquetes de esa IP, y el incidente queda registrado."

---

## 1. Terminales que hay que abrir

| Terminal | Comando de conexión | Para qué |
| --- | --- | --- |
| **GW** | `ssh ubuntu@10.20.12.231` | Lanzar el ataque |
| **APP** | `ssh -p 5810 ubuntu@10.20.12.231` | Comandos de R5 |
| **APP-2** | `ssh -p 5810 ubuntu@10.20.12.231` | Monitor de incidentes en vivo |
| **H1** | `ssh -p 5811 ubuntu@10.20.12.231` | Usuario legítimo (docente) |
| **IDS** | `ssh -p 5808 ubuntu@10.20.12.231` | Ver la alerta de Suricata |

- En **APP** y **APP-2**, entra a la carpeta del proyecto: `cd ~/sdn-r5`
- Pon la letra grande en todas las terminales.
- Si no conecta, revisa que estés en la red de la PUCP o con la VPN.

**Necesito tener a mano:**
- la contraseña de `ubuntu` en **gw**, porque el ataque usa `sudo`;
- la contraseña de **`docente_demo`**, para entrar al portal.

---

## 2. Antes de la clase (preparación)

### 2.1 Revisar que R5 esté limpio
**APP:**
```
python3 tools/demo_r5.py estado
python3 tools/demo_r5.py bloqueos
```
✔️ Debe salir:
- el servicio `sdn-r5` activo;
- Floodlight con 5 switches y **sw5 (borde) conectado**;
- **"No hay IPs bloqueadas"**.

### 2.2 Ensayar solo el tráfico normal (sin ataque)
**APP**, abre la puerta temporal por 5 minutos:
```
python3 tools/demo_path.py apply --seconds 300
```
**GW:**
```
sudo bash ~/g2-demo/demo_attacks.sh e0
```
✔️ Deben salir tres líneas `GET /g2-normal -> HTTP 200` y "== Fin".

> Si sale `HTTP 000` y "El exterior no llega al LMS", la puerta temporal no está abierta: repite el `demo_path.py apply`.

### 2.3 ⚠️ La .2 ya es reincidente: el bloqueo durará 1 hora
R5 **duplica la duración del bloqueo** cada vez que la misma IP vuelve a ser bloqueada en 24 h (`escalation_factor: 2`, tope de 3600 s). El 27/11 la .2 ya fue bloqueada **4 veces** en los ensayos del grupo (300 → 600 → 1200 → 2400 s). **El próximo bloqueo de la .2 durará 3600 s (1 hora).**

Esa memoria de reincidencias vive **en la RAM del servicio** (`RepeatTracker`) y se borra si se reinicia `sdn-r5`. Hay dos opciones; acordarla con Paola, porque el servicio es suyo:

- **Opción A (recomendada): reiniciar R5 antes de la clase.** Así el bloqueo vuelve a durar 300 s. Lo ejecuta quien tenga la contraseña de app:
  ```
  sudo systemctl restart sdn-r5
  python3 tools/demo_r5.py estado
  ```
  ✔️ Después del reinicio, el servicio debe estar activo y sw5 conectado. **Desde ese momento nadie debe volver a correr `e1`, `e3` ni `e4` con la .2.**
- **Opción B: no reiniciar** y aprovecharlo en la demo. El incidente mostrará *"bloqueadas 203.0.113.2 por 3600 s"*: lo explico como el castigo creciente a reincidentes y en el paso 6 libero a mano con `desbloquear`.

Tampoco ensayar `e1` después de decidir esto: cada ensayo cuenta como reincidencia.

---

## 3. Demo en vivo

### Paso 1 – Preparar (30 s)

**APP**, abrir la puerta temporal por 25 minutos:
```
python3 tools/demo_path.py apply --seconds 1500
```
🗣️ *"Abrimos un camino temporal de 25 minutos para que el equipo externo de prueba llegue al servidor de h5."*

**APP-2**, dejar el monitor en vivo visible:
```
python3 tools/demo_r5.py vigilar
```
🗣️ *"Aquí van a aparecer los incidentes de R5 en tiempo real."*

---

### Paso 2 – Ataque y bloqueo (2 min)

**GW:**
```
sudo bash ~/g2-demo/demo_attacks.sh e1
```
✔️ Debe salir:
1. Tráfico normal con `HTTP 200`.
2. El ataque: un escaneo con User-Agent "Nmap NSE".
3. **"-> BLOQUEADO (visto por el atacante N ms después del inicio)"**.

📝 **Anotar el número de ms.**

🗣️ *"El ataque sale de un equipo de nuestra topología: el exterior simulado en gw. Es un escaneo tipo Nmap, que Suricata clasifica con severidad 1."*

⚠️ **No cerrar esta terminal ni presionar Ctrl+C.** El script se queda diciendo *"esperando desbloqueo del operador..."*, y cuando el bloqueo vence escribe **"acceso restablecido"**.

---

### Paso 3 – Evidencia: alerta → decisión → regla → registro (2 min)

**IDS**, la alerta de Suricata:
```
grep '"203.0.113.2"' /var/log/suricata/eve.json | grep '"alert"' | tail -2 | jq -c '{timestamp, firma: .alert.signature, severidad: .alert.severity}'
```
✔️ La alerta con la firma del escaneo y **severidad 1**.
🗣️ *"Suricata detecta el escaneo y genera una alerta de severidad 1. Esto cumple 'IDS integrado' y 'lectura de alertas'."*

**APP**, el incidente registrado por R5:
```
python3 tools/demo_r5.py incidentes -n 1
```
✔️ Acción **BLOCK**, el motivo, la IP 203.0.113.2, la duración (300 s con la opción A; 3600 s con la opción B) y los tiempos *detección → decisión* y *decisión → regla* en ms.
🗣️ *"R5 leyó la alerta y, como es severidad 1, decidió bloquear de inmediato. El incidente queda registrado con la hora, el motivo y los tiempos."*
🗣️ Si sale **3600 s**: *"Esta IP ya fue bloqueada antes en las últimas 24 horas, así que R5 la trata como reincidente y duplica el castigo cada vez, hasta un máximo de una hora."*

**APP**, las reglas en el switch de borde:
```
python3 tools/demo_r5.py reglas
```
✔️ **2 reglas DROP en sw5** (`-in` y `-out`), solo para 203.0.113.2, con paquetes ya descartados.
🗣️ *"Esta es la regla instalada en el switch de borde sw5. Está descartando los paquetes del atacante."*

---

### Paso 4 – Tráfico legítimo sin bloqueo (1,5 min)

**APP**, confirmar que solo está bloqueado el atacante:
```
python3 tools/demo_r5.py bloqueos
```
✔️ Solo aparece **203.0.113.2** y los segundos que le faltan.

**Iniciar sesión como `docente_demo`** en el portal a través de h1 (en el navegador, igual que en R1).
🗣️ *"Entro como docente; el sistema me abre el acceso según mi rol."*

**H1:**
```
curl -sk -o /dev/null -w "LMS -> HTTP %{http_code}\n" https://192.168.10.101/
```
✔️ `LMS -> HTTP 200`

🗣️ *"Mientras el atacante sigue bloqueado, el docente usa el LMS con normalidad. El bloqueo es selectivo: castiga solo al culpable y no paraliza la red. Esto cumple 'tráfico legítimo sin bloqueo'."*

> **¿Por qué no pruebo con otro visitante de afuera?** La red, por diseño, no acepta visitantes externos salvo los autorizados explícitamente. Otro visitante sería rechazado por la regla general de sw5, no por R5, y la prueba no demostraría nada.

---

### Paso 5 – Prueba 3 (R5-03): IP de confianza dentro de una red bloqueada (1,5 min)

**Idea:**
> "Si bloqueamos toda una red, pero dentro de ella hay una IP de confianza, esa IP queda protegida. La lista blanca gana sobre la lista negra."

**APP**, mostrar la lista blanca real de R5:
```
grep -A7 '"whitelist"' /etc/sdn-r5/policy.json
```
✔️ Debe salir:
- `192.168.10.254` (gateway)
- `192.168.10.10` (portal)
- `192.168.0.0/24` (red de gestión)
- `192.168.3.31` (DNS de la PUCP)
- `8.8.4.4`

🗣️ *"Estas IPs nunca se bloquean, aunque generen alertas, para no dejar sin servicio a la propia infraestructura."*

**APP**, ejemplo en vivo con la lógica real de R5 (copiar el bloque completo):
```
python3 -B -c "
import ipaddress
from r5.intel import ThreatIntel
i = ThreatIntel([ipaddress.ip_network('192.168.3.31/32')], '192.168.3.0/24')
for ip in ('192.168.3.31', '192.168.3.32'):
    print(ip, '-> maliciosa' if i.is_malicious_ip(ip) else '-> protegida (lista blanca)')
"
```
✔️ Debe salir:
```
192.168.3.31 -> protegida (lista blanca)
192.168.3.32 -> maliciosa
```
🗣️ *"Pusimos toda la red 192.168.3.0/24 en la lista negra y solo la .31 en la blanca. Son dos IPs vecinas de la misma red: la .31 queda protegida y la .32 se marca como maliciosa."*

**APP**, las pruebas automáticas que lo respaldan:
```
python3 -m unittest tests.test_r5_03_is_malicious_ip -v
```
✔️ Cuatro líneas `... ok` y al final `Ran 4 tests ... OK`.

| Prueba | Qué verifica |
| --- | --- |
| 5.3.1 | 203.0.113.66 (lista negra) es maliciosa; 203.0.113.2 (normal) y 192.168.3.31 (lista blanca) no |
| 5.3.2 | Límites de una red bloqueada: .130 y .191 dentro de 203.0.113.128/26, .192 fuera |
| **5.3.3** | **Si una IP está en ambas listas, gana la blanca** ← la de esta demo |
| 5.3.4 | Si llega algo que no es una IP válida ("abc", "300.1.1.1", vacío), R5 no falla |

🗣️ *"Además del ejemplo en vivo, las 4 pruebas automáticas de R5-03 pasan. La 5.3.3 confirma que la lista blanca siempre gana."*

---

### Paso 6 – Recuperación (1 min)

- **Con la opción A (300 s):** esperar a que la terminal **GW** muestre **"-> acceso restablecido"**.
- **Con la opción B (3600 s):** no se puede esperar una hora. Liberar a mano con el comando de más abajo; la terminal GW mostrará "acceso restablecido" en pocos segundos.

**APP:**
```
python3 tools/demo_r5.py reglas
python3 tools/demo_r5.py bloqueos
```
✔️ **0 reglas DROP** y **"No hay IPs bloqueadas"**.

🗣️ *"Pasado el plazo de 300 segundos, la regla se retira sola y el atacante vuelve a tener acceso. El bloqueo es temporal, para no castigar para siempre un posible falso positivo."*

⏱️ **Si no hay tiempo para esperar**, el operador libera a mano:
```
python3 tools/demo_r5.py desbloquear 203.0.113.2
```
🗣️ *"El operador puede liberar antes; si no, vence solo a los 300 s."*

> **Coordinar con el grupo:** los pasos 3 a 5 duran unos 4 minutos y el bloqueo dura 5. Si otro compañero presenta la prueba 1 o la 2 de R5 justo después de mi paso 5, el bloqueo vence mientras tanto y nadie espera en silencio.

---

### Paso 7 – Métricas (30 s)

🗣️ Leer en voz alta:
- **Tiempo visto por el atacante** (paso 2): *"el atacante quedó bloqueado N ms después de iniciar el ataque"*.
- **Tiempos internos de R5** (salida de `incidentes`, paso 3): *"detección → decisión X ms, decisión → regla Y ms"*.

📝 Anotar estos números: sirven para la sección de métricas del informe.

---

## 4. ✅ Lo que cubro de la lista de la guía (R5)

| Punto de la guía | Dónde lo muestro |
| --- | --- |
| 1. IDS integrado con el controlador | Pasos 2 y 3 (Suricata → R5 → Floodlight) |
| 2. Lectura de alertas del IDS | Paso 3 (alerta en `eve.json` y monitor `vigilar`) |
| 3. Respuesta según severidad | Paso 3 (severidad 1 → bloqueo inmediato) |
| 4. Bloqueo de IP en el switch de borde | Paso 3 (`reglas`: DROP en sw5) |
| 5. Logs de incidentes | Paso 3 (`incidentes`) |
| 6. Flujo completo de bloqueo | Pasos 2 → 3 → 6 |
| 7. Flujo de tráfico legítimo sin bloqueo | Paso 2 (HTTP 200 antes del ataque) y paso 4 (docente con LMS 200) |

---

## 5. 🚫 Lo que NO hay que hacer

- **No** correr `demo_attacks.sh todo`, `e3` ni `e4`: usan la misma IP y la penalización se acumula.
- **No** cerrar la terminal GW ni presionar Ctrl+C mientras dura el bloqueo.
- **No** correr `demo_path.py remove` antes de terminar.
- **No** ensayar `e1` antes de la clase (cada ensayo alarga el bloqueo en vivo).
- **Coordinar con quien haga la prueba 2:** `e3` también usa la .2. Si la prueba 2 va después de la mía, la .2 llegará bloqueada o reincidente. Lo mejor es que la prueba 2 use otra IP autorizada, armada igual que la .66 (su propio espacio en gw más su copia de `demo_path`).

## 5.1 Cambios del armado de prueba el 27/11 (no afectan mis comandos)
- En gw, la **.2** sigue en el espacio `g2-p03-exterior`, ahora sobre un bridge (`br-r5demo`). `demo_attacks.sh` la sigue usando igual: Suricata registró tráfico HTTP de la .2 después del cambio.
- La **.66** (prueba 1, lista negra) vive en otro espacio aislado, `g2-r5-lista`, con su propia copia de `demo_path` (reglas `g2-r5test66-`). No es parte de mi demo.
- La lista negra actual contiene `203.0.113.66` y la red `203.0.113.128/26`. La .2 **no** está en la lista negra: se bloquea por comportamiento (alerta Nmap de severidad 1), no por lista.

---

## 6. 🆘 Si algo falla (diagnosticar en voz alta suma 1 punto)

| Síntoma | Causa probable | Qué hacer |
| --- | --- | --- |
| `e0` o `e1` dicen "El exterior no llega al LMS" / `HTTP 000` | La puerta temporal no está abierta o venció | `python3 tools/demo_path.py apply --seconds 1500` y repetir |
| `e1` no llega a "BLOQUEADO" | R5 o el colector no recibió la alerta | `python3 tools/demo_r5.py estado` y mirar si llegó algún evento en la terminal `vigilar` |
| El `curl` del paso 4 da `000` o timeout | La sesión de `docente_demo` se cerró o venció | Volver a entrar al portal y repetir el `curl` |
| El bloqueo dura 600–3600 s en vez de 300 | La .2 ya había sido bloqueada en las últimas 24 h y R5 no se reinició | Explicarlo (penalización por reincidencia) y liberar con `desbloquear` |
| `e1` dice "El exterior no llega al LMS" aunque se abrió el camino | La .2 sigue bloqueada por un ensayo anterior | `python3 tools/demo_r5.py bloqueos`; si aparece la .2, `desbloquear 203.0.113.2` y repetir |
| `python3 -m unittest ...` dice "No module named tests" | No estoy en la carpeta del proyecto | `cd ~/sdn-r5` y repetir |

---

## 7. Preguntas probables del jurado

- **¿Por qué el bloqueo va en sw5?** Es el switch de borde, donde entra el tráfico del exterior. Se corta antes de que llegue a la red interna.
- **¿Por qué dura 300 s y no para siempre?** Para no castigar indefinidamente un posible falso positivo. Si la IP reincide en 24 h, la duración se duplica, hasta un máximo de 1 hora.
- **¿Qué pasa con alertas de menor severidad?** Severidad 2 bloquea solo si hay 3 alertas en 60 s; severidad 3 solo se registra.
- **¿Cómo evitan bloquear a la propia infraestructura?** Con la lista blanca (gateway, portal, red de gestión, DNS de la PUCP), que siempre gana sobre la lista negra. Es la prueba 5.3.3.
- **¿Y si el ataque viene de otra IP externa legítima?** Por diseño, la red no acepta visitantes externos salvo los autorizados explícitamente. A esos los protege la lista blanca.
- **¿Cuánto tarda en detectar y bloquear?** Los ms medidos hoy (paso 7).
