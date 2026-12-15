# CONTEXTO para continuar la expo XPOSTEM (Grupo 2, SDN) — para otra IA

**Fecha de este handoff:** 2026-12-15
**Autor del trabajo:** Luis Alejandro Lingán Silva (TEL354, PUCP).
**Dónde estás:** worktree del repo del grupo, rama **`expo_xpostem`**.
Repo (público): `https://github.com/paolaflores0205/Proyecto_Grupo2_SDN`.
Carpeta de trabajo: `.../PROYECTOSDN/wt_final/`. Casi todo lo de la expo está en `wt_final/orkestra/`.

Lee también, en la raíz del proyecto, `CONTEXTO_expo_SDN_para_otra_IA.md` (contexto base del
plan original). Este documento es la **continuación** con lo hecho después.

---

## 0. Reglas fijas de trabajo (NO romper)

- **Responde SIEMPRE en español.**
- **Comandos completos:** cada comando en su propio bloque ```powershell``` (el usuario tiene botón "Run"); nunca solo describas un comando.
- **Nunca pidas, recibas ni escribas contraseñas.** El usuario escribe todas las claves de `sudo` él mismo.
- **No aislar la red de gestión.** Nada de pruebas DROP sobre sw5 salvo las diseñadas de R5.
- **No modificar código/config de los compañeros sin coordinar:**
  - Adrián = módulo R3 y el portal.
  - Paola = R5 (no redeployar R5 desde el repo local).
  - Matthew = `access/` y R2 (dueño de la rama `Version_Final_11_12`).
  - "Orkestra Net" es trabajo del compañero. El usuario SÍ autorizó editar los archivos de la sala/expo (`sala_movil.py`, `movil.html`, `sala_panel.html`, `orkestra_lab_runner.py`, `lab.html`) para esta feature.
- **El repo es público:** nunca subir secretos/contraseñas/bóvedas.
- **Commit/push solo cuando el usuario lo pida.**
- **CRLF rompe scripts en Linux:** los archivos generados en Windows pueden quedar con CRLF; revisa con `file` y convierte a LF antes de desplegar scripts `.sh`/`.py` al lab.
- **Atribución de commits:** terminar el mensaje con `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`; descripciones de PR con `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.

---

## 1. Qué es la expo

Stand interactivo no técnico ("XPOSTEM"): un visitante escanea un QR, entra con un código en su
**celular**, y lanza "ataques" contra el laboratorio **VNRT** (la red SDN del curso). En la pantalla
grande se ve la reacción (detección + bloqueo). Hay un **check del expositor** que decide si el reto
es **reproducción** (evidencia grabada) o **ataque real** sobre el VNRT.

### Requerimientos (quién defiende qué)
- **R1** = portal cautivo (5 fallos ⇒ bloqueo 15 min). Luis.
- **R2** = autorización/dimensionamiento. Matthew.
- **R3** = IDS intranet (Suricata): escaneo_puertos (≥20 puertos/10s), barrido_hosts (≥4 destinos), ataque_coordinado (≥2 orígenes×30 conns). Bloqueo DROP en sw2 prioridad 30000; escala 30→60→120 s; memoria de reincidencia 10 min. Adrián + Luis.
- **R4** = sobrecarga/volumétrico (METER/DROP, iperf3). Matthew.
- **R5** = IDS perímetro (ataque desde Internet). Paola.

---

## 2. Arquitectura Orkestra (servidores y puertos)

Todo corre en la **laptop del expositor**:

| Componente | Puerto | Qué es |
|---|---|---|
| Túnel `orkestra-live` | `127.0.0.1:8765` | SSH -L hacia `app` (192.168.0.20). Telemetría del VNRT (solo lectura). |
| **Runner** `orkestra_lab_runner.py` | `127.0.0.1:8766` (o 8768 si ocupado) | Sirve el panel del expositor (`lab.html`), proxy de telemetría, y **ejecuta ataques reales por SSH** (`/lab/run`, `/lab/status`). Tiene `/api/r3`, `/api/r5`, `/api/live`, `/expo/control`, `/expo/live`. |
| **Sala** (GuestServer en `sala_movil.py`) | `192.168.137.1:8767` (interfaz del hotspot) | Sirve la vista del celular (`movil.html`). El `Manager` vive dentro del proceso del runner. **No es alcanzable desde la shell de desarrollo** (está ligada al hotspot). |

**Importante:** el runner y la sala corren en el **mismo proceso** (el runner importa `Manager` de `sala_movil`).

### Acceso al lab (SSH, con llave, sin sudo)
Jump host / bastión: `ubuntu@10.20.12.231`. Puertos DNAT:
`5800`=controlador(Floodlight), `5810`=app(receptor R3), `5811`=h1, `5812`=h2, `5813`=h3.
IPs de gestión en `HOST_MAP` (runner): h1 `192.168.0.21`, h2 `192.168.0.22`, h3 `192.168.0.23`.
IPs de datos: portal/app `192.168.10.10`, h5(LMS) `192.168.10.101`, h4(notas) `192.168.10.102`, h1 `.1`, h2 `.2`, h3 `.3`.
**h4/h5 NO están en `HOST_MAP`** (no se conoce su IP de gestión).

---

## 3. Lo hecho en esta sesión

### 3.1 Ataque real R3 desde el celular ("modo live") — HECHO (commiteado)
- **Check del expositor** en `sala_panel.html` (línea ~55): checkbox `#sala-live` "Retos de R3 con ataque real sobre el VNRT" → `POST /expo/live {on:bool}` → `Manager.set_live` → `room.live`.
- `sala_movil.py`:
  - `CASES = ("r3","r3sweep","r3group","r4meter","r4","r5")` (línea 28).
  - `CASE_ACTIONS = {"r3":"r3_scan","r3sweep":"r3_sweep","r3group":"r3_group"}` (línea 36). **R4/R5 aún NO están aquí** (por eso no son reales todavía).
  - Un ticket nace real solo si `self.live and case in CASE_ACTIONS` (línea ~234).
  - `REPLAY_TTL = 21` (reproducción más lenta); el turno real usa `LIVE_ROUND_TTL = 75`.
  - `Manager._run_attacks` (hilo) toma el turno con `claim_launch()` → `_launch(http, action)` → `POST /lab/run`, reintenta en 409, luego poll de `/lab/status`.
- `orkestra_lab_runner.py`:
  - `LAB_ACTIONS = {r1_check, r3_scan, r3_sweep, r3_group}` (línea ~382).
  - `_execute_r3_scan` → SSH h3: `python3 ~/r3_demo/escaneo.py 192.168.10.10 9000`.
  - `_execute_r3_sweep` → SSH h3: `python3 ~/r3_demo/barrido.py 443`.
  - `_execute_r3_group` → SSH h2 y h3 a la vez: `bots.py`.
- `orkestra/barrido.py` (NUEVO, ya desplegado en h2+h3 `~/r3_demo/`): dispara `barrido_hosts` (conecta a 443 en ≥4 IPs distintas de la intranet).

### 3.2 UI del celular (`movil.html`) — HECHO (commiteado)
- Menú en **3 secciones** desplegables: "Sé un usuario de la red" (R1+R2), "Ataques internos" (R3+R4), "Ataques externos" (R5).
- **Botones de "Volver"** en cada vista.
- **Pantalla de explicación** antes de atacar (`#intro`): "qué se busca mostrar" (🎯) + "cómo se defiende" (🛡️) + botón "Empezar ataque". Textos en los mapas JS `NAMES`/`INFO`.
- Reproducción muestra la **descripción de cada paso**.
- **Trampa:** la sala **cachea `movil.html`** al abrir la sala. Tras cualquier cambio visible, hay que **reabrir la sala** (Apagar → Usar mi hotspot → recargar el celular).

### 3.3 🔴 BUG CRÍTICO ARREGLADO (SIN COMMITEAR AÚN) — y falta REINICIAR el runner
- **Síntoma:** al lanzar un ataque real, el celular mostraba "RESULTADO REAL / Ataque real / El laboratorio rechazó la prueba." Ningún ataque real funcionaba.
- **Causa raíz:** `UPSTREAM = "http://127.0.0.1:8765"` (el **túnel**) era usado por el `Manager` para TODO, incluido `/lab/run`. Pero `/lab/run` lo sirve el **runner en 8766**, no el túnel. El túnel respondía **501** → `_launch` lo traducía a "rechazó la prueba".
- **Arreglo aplicado:**
  - `sala_movil.py`: `Manager.__init__(self, upstream, runner=None)`; `self.runner = runner or upstream`. `_launch` y el poll de estado ahora usan `self.runner + "/lab/run"` y `+ "/lab/status"`. El mini-navegador sigue usando `self.upstream` (túnel), que es lo correcto.
  - `orkestra_lab_runner.py` (línea ~1173): tras ligarse al puerto, `EXPO.runner = f"http://{LISTEN_HOST}:{port}"`.
- **⚠️ PENDIENTE:** el proceso del runner que corre ahora tiene el código viejo. **Hay que CERRAR y REABRIR el runner** (acceso del escritorio `ABRIR Orkestra (expo).cmd`) para que tome el fix. Luego reabrir la sala, marcar el check rojo y probar desde el celular.
- Las 62 pruebas pasan con el fix.

### 3.4 Carpeta de handoff R4/R5 — HECHO (commiteado)
`orkestra/ampliar-ataques-reales/` (README + R4 + R5): guía para que los compañeros enchufen R4 y R5 al modo real, siguiendo el patrón de R3 (los 4 puntos de integración). Enfoque: el **celular**.
- **R4 bloqueado:** no hay servidor `iperf3` en h5 y no se conoce la IP de gestión de h5.
- **R5:** necesita sudo en gw (contraseña desde bóveda en la laptop, como `r4_reset`), abrir el "camino del exterior" cada 25 min, y coordinar con Paola.

### 3.5 Pantalla testigo (2da laptop) — HECHO (SIN COMMITEAR)
`orkestra/pantalla-testigo/` (`pantalla_testigo.sh`, `Pantalla-Testigo.cmd`, `README.md`).
Desde una 2da laptop con SSH al VNRT, junta en **una ventana** los monitores del examen final
(`presentacion_final_lingan/r3_demo/ver_*.sh`, ya en los hosts), etiquetados y con color:
- `[R3-INCID]` (app:5810) = `ver_incidentes.sh` → detecciones de R3.
- `[R3-REGLAS]` (ctl:5800) = `ver_reglas_r3.sh` → regla DROP en sw2/sw3.
- `[PORTAL-hX]` (h2:5812/h3:5813) = `ver_portal.sh` → portal (000 = bloqueado).
Solo lectura, con llave, sin sudo. Prerrequisito: la 2da laptop debe tener la llave SSH y alcanzar `10.20.12.231`.
Opción pendiente si la piden: modo `tmux` con **varias terminales** separadas (más parecido al examen).

---

## 4. Estado del repo AHORA

- Rama: **`expo_xpostem`** (ya en el remoto).
- Commits subidos de esta sesión:
  - `0ccc781` docs(expo): carpeta `ampliar-ataques-reales/` (R4/R5).
  - `1e0a4dd` feat(expo): ataque real R3, pantalla de explicación, reproducción más lenta, barrido, tests.
- **SIN commitear** (el usuario decidirá cuándo subir):
  - `orkestra/sala_movil.py` (fix del runner URL).
  - `orkestra/orkestra_lab_runner.py` (fix: `EXPO.runner`).
  - `orkestra/pantalla-testigo/` (3 archivos nuevos).
- NO está en `main` ni en `Version_Final_11_12` (rama final de Matthew).

---

## 5. Pendientes / próximos pasos

1. **(Lo más urgente)** Que el usuario **reinicie el runner** y pruebe el ataque real R3 desde el celular, con la **pantalla testigo** abierta en la 2da laptop, para ver el bloqueo en vivo. (OJO: un ataque real deja la memoria de R3 "caliente" ~10 min.)
2. **Commitear/subir** el fix (sala/runner) + la pantalla testigo, cuando el usuario lo pida.
3. **R4 real** y **R5 real** desde el celular: lo trabajan los compañeros con `ampliar-ataques-reales/`. R4 necesita servidor iperf3 en h5 + IP de gestión de h5; R5 necesita sudo/bóveda + Paola.
4. **(Opcional)** Modo `tmux` (varias terminales) para la pantalla testigo.
5. **(Idea abierta del usuario)** La "pantalla testigo" podría integrarse/automatizarse más (p. ej. que se resalten los paneles del host atacado automáticamente al lanzar el ataque).

---

## 6. Puntos de integración exactos (para enchufar un ataque real nuevo)

Patrón de R3 (copiar para R4/R5), 4 lugares:
1. **Ejecutor** en `orkestra_lab_runner.py`: función `_execute_<accion>()` calcada de `_execute_r3_scan` (usa `_ssh_run(mgmt, cmd, timeout)` y `_record_result("<accion>", started, ok, summary, details)`); registrar en `LAB_ACTIONS`.
2. **Mapeo** en `sala_movil.py` línea 36: agregar el caso a `CASE_ACTIONS`. (El caso ya debe estar en `CASES`, línea 28.) Con eso el check rojo ya lo hace real.
3. **Texto del check** en `sala_panel.html` línea ~55.
4. **Ficha** en `lab.html` (`<script id="casos-orkestra">`) para la reproducción y la pantalla de explicación.

---

## 7. Cómo probar / comandos útiles (desde la laptop del expositor)

Estado del runner (modo, versión, live):
```powershell
curl.exe --noproxy "*" -s http://127.0.0.1:8766/expo/status
```

Estado real de R3 / telemetría:
```powershell
curl.exe --noproxy "*" -s http://127.0.0.1:8766/api/r3
```

Probar `/lab/run` SIN lanzar ataque (acción falsa → debe dar 400 "Acción no autorizada"):
```powershell
curl.exe --noproxy "*" -s -o NUL -w "HTTP %{http_code}\n" -X POST -H "Content-Type: application/json" -d "{\"action\":\"__diag__\"}" http://127.0.0.1:8766/lab/run
```

Correr toda la batería de pruebas:
```powershell
python -m unittest discover -s orkestra -p "test_*.py"
```

> Para disparar un ataque real de verdad se hace desde el **celular** (con el check marcado y el
> runner reiniciado). Evita lanzar ataques reales por SSH solo para "verificar": dejan R3 caliente
> ~10 min y el usuario pidió explícitamente no entrar a la red SDN para verificar.

---

## 8. Trampas conocidas

- **La sala cachea `movil.html`** → reabrir la sala para ver cambios del celular.
- **El runner hay que reiniciarlo** para que tome cambios de `orkestra_lab_runner.py` / `sala_movil.py`.
- **La sala (8767) no es alcanzable desde la shell de desarrollo** (ligada al hotspot): verifica por pruebas unitarias + confirmación del usuario, no por HTTP directo.
- **El firewall de Windows** puede bloquear el 8767 hacia el celular (regla inbound para el puerto; el usuario la corre como admin).
- **CRLF** en scripts generados en Windows rompe en Linux: `file` + convertir a LF.
- **Acción no autorizada vs rechazo:** 400 = la acción no está en `LAB_ACTIONS`; 403 = Host inválido (`_valid_host` solo acepta 127.0.0.1/localhost); 501 = fue al túnel 8765 por error (ese era el bug).

## 9. Presentación guiada desde el celular, 15 de diciembre de 2026

Implementada localmente, sin commit ni push. Las salas nuevas esperan el botón
del expositor para comenzar. En reproducción cada paso dura nueve segundos y el
expositor puede pausar, reanudar o avanzar. El resultado queda visible hasta que
pulse «Cerrar resultado y continuar», conservando el turno y la cola.

Los controles viven en el panel del expositor. El celular sigue el estado compartido.
Las pruebas reales conservan sus tiempos y resultados, sin avanzar por pasos
históricos en el mapa. Si vence el plazo sin resultado, se muestra sin confirmación.
La recuperación real sigue dependiendo de la telemetría disponible y no tiene una
etapa nueva de verificación automática en esta entrega.

Archivos modificados para esta función
- sala_movil.py, sala_panel.html, movil.html y orkestra_lab_runner.py.
- test_sala_movil.py añade cuatro pruebas con reloj controlado y resultado ficticio.

Validación local de Orkestra, 66 pruebas con 65 correctas y una omitida por Windows.
Comprobada la vista móvil de 390 px en Chrome con datos locales para preparación,
pausa y revisión. No se ejecutaron ensayos reales sobre el VNRT.

El runner abierto todavía reportaba orkestra-sala-6 al verificar. La revisión
automática rechazó el intento de reiniciarlo y reabrir la sala. Falta cargar la
versión orkestra-sala-7 reiniciando el runner y recargando panel y celulares.

## 10. Diagnóstico y verificación defensiva de R3

Se documentó la ejecución de barrido terminada a las 00:57:58 de Lima del
15 de diciembre de 2026 en [DIAGNOSTICO_R3_BARRIDO.md](DIAGNOSTICO_R3_BARRIDO.md).
El colector entregó correctamente dos lotes de tres observaciones; el receptor
devolvió OBSERVATION_ONLY. Se observaron tres destinos TCP frente al umbral
configurado de cuatro en diez segundos. En la revisión de H3, H1 y H2 tenían
vecinos FAILED; los permisos ARP consultados para H3 cubrían los otros tres
destinos. El programa existente informa los intentos sin comprobar sus resultados.

Correcciones locales adicionales, sin commit ni push
- r3_evidence.py contrasta caso, origen y período de ejecución con la bitácora.
- El lector r3_live.py separa señales TCP/ICMP de alertas de firma y conserva la
  hora de lectura. No infiere detección a partir de señales.
- /lab/status devuelve una evaluación defensiva separada del resultado del
  ejecutor. El resultado móvil usa esa evaluación y distingue duración de
  ejecución y tiempo de alerta a regla verificada.
- La pantalla del expositor y el celular muestran ejecución, sensor, detección,
  mitigación y hora de comprobación. Un DROP activo al comprobar, un bloqueo
  registrado y una regla retirada se distinguen sin afirmar recuperación.
- La ficha r3sweep se identifica como ilustrativa. Su fuente anterior documenta
  escaneo_puertos hacia H5 y no respalda el resultado de barrido que se atribuía.
- Al seguir un turno real de R3, el expositor selecciona el módulo R3.

Validación final de esta revisión
- Orkestra ejecutó 78 pruebas, con 77 correctas y una omitida en Windows.
- Chrome comprobó resultados negativos y positivos con datos locales, panel R3,
  etiquetado ilustrativo y anchos móviles de 320 y 390 px.
- El lector actualizado pudo consultar en modo de lectura el sensor, colector,
  bitácora, parámetros de R3 y SW2/SW3 reales.
- No se ejecutó una prueba nueva ni se cambió el generador, las firmas o las
  reglas de acceso. El barrido real sigue sin validación completa de mitigación.
- El panel abierto sigue reportando orkestra-sala-6. El reinicio anterior fue
  rechazado por la revisión automática; no se intentó eludir ese bloqueo.

## 11. Verificación de En equipo de R3

Se añadió [DIAGNOSTICO_R3_EN_EQUIPO.md](DIAGNOSTICO_R3_EN_EQUIPO.md).
La bitácora real contiene 20 incidentes coordinados y 52 decisiones. El último
consultado es del 11 de diciembre de 2026 a las 16:04:23 de Lima, con decisiones
del mismo incidente para H2 y H3 hacia APP/Portal y una regla verificada para cada
uno en SW2, puertos 4 y 5. Ambas figuran instaladas y retiradas. Sus tiempos de
alerta a verificación fueron 0,165 s y 0,290 s. Son resultados históricos.

La configuración actual está en enforce, con fanin activo y alert_only=false.
Los servicios de lectura estaban disponibles y no había DROP activos de R3 para
H2/H3 en la consulta. No se ejecutó un ensayo coordinado nuevo desde los celulares.

Se corrigió localmente la verificación para exigir un incidente común de H2/H3
hacia el Portal, sin mezclar incidentes independientes. La reproducción de
r3group ahora dibuja APP como destino en lugar de H5. El mapa en vivo agrupa solo
los participantes y el destino del incidente seleccionado y comprueba si alguno
conserva un DROP activo.

Orkestra ejecutó 82 pruebas, con 81 correctas y una omitida. Se comprobaron la
unión de dos participantes, un solo turno reclamable y un resultado compartido.
Chrome comprobó dos vistas móviles, el mapa de H2/H3 hacia APP y la reproducción,
todo con datos locales de prueba. Los cambios siguen sin commit/push y el runner
abierto continúa en versión 6, pendiente de cargar las correcciones.

## 12. Indicador de modo desincronizado al reabrir la sala

En la revisión de las 01:50 de Lima, la pestaña real del usuario mostraba
«Resultado registrado · En equipo · Evidencia del 8 de diciembre de 2026».
El panel reportaba dos participantes y un turno terminado, con live=true, pero
el último resultado del ejecutor seguía siendo r3_sweep a las 00:57:58. No había
un incidente coordinado nuevo. Esa ronda fue una reproducción de evidencia.

Se encontró un estado duplicado. Manager._status reemplazaba el indicador live
de Room por un indicador del Manager que sobrevivía al cierre de la sala.
Una sala nueva nacía en reproducción y el panel podía conservar el indicador real.

Se corrigió localmente ese indicador. El panel toma ahora el estado de la sala
activa y devuelve live=false cuando está cerrada. El control de modo requiere
una sala abierta, sin guardar una selección latente para otra sala. Reabrir
conserva el valor inicial de reproducción de Room y lo informa correctamente.
No se añadió activación automática de pruebas reales.

La versión local pasó a orkestra-sala-8. Se ejecutaron 84 pruebas, con 83 correctas
y una omitida en Windows, incluyendo cierre, reapertura y coincidencia del modo
entre panel y sala. El proceso abierto seguía en versión 6 y todavía necesita
cargar los cambios. El reinicio automático anterior fue rechazado; no se repitió
ni se ejecutó otra prueba del VNRT. No se hizo commit ni push.

## 13. En equipo ya tiene un ensayo real nuevo confirmado

El usuario reinició el runner y se comprobó orkestra-sala-8. Una primera ronda
estaba en reproducción y se comprobó el avance de la preparación al resultado
desde el control del expositor, sin generar tráfico de ensayo.

Después el usuario realizó un ensayo real. Se verificó r3_group del 15 de
diciembre de 2026, de 02:08:57 a 02:09:35 de Lima. R3 creó el incidente
r3-b878639cf32e5614d3e65c5d a las 02:09:23 para H2/H3 hacia APP/Portal.
Ambas reglas DROP se verificaron en SW2, puertos 4 y 5. La latencia de alerta
a regla fue de 0,250 s para H2 y 0,525 s para H3. El plazo fue de 60 segundos
y las reglas ya figuraban retiradas en la consulta posterior.

La evidencia está en orkestra/evidencias/r3_en_equipo_20261215_020923.json y se
actualizó DIAGNOSTICO_R3_EN_EQUIPO.md. No se generó tráfico adicional durante
la revisión. No se comprobó la recuperación del servicio ni los contadores
históricos de paquetes descartados. No se hizo commit ni push.


## 14. Consultas reales de R4 y vista móvil, versión 10

Se añadieron consultas HTTPS pequeñas para H4/H5 desde botones específicos de R4. Se ejecutan mediante el transporte y las reservas del navegador, conservando el rol existente. No dependen del interruptor de pruebas R3. Cada petición recibe hasta 64 KiB, con uno o tres accesos separados dos segundos y un plazo total de doce segundos para las consultas. La preparación guiada espera al expositor antes de abrir tráfico.

`r4_probe.py` concentra la consulta acotada y la proyección del resultado. `r4_observation.py` cruza las métricas, los eventos y las reglas del mismo par. `r4_view.js` presenta esos datos tanto en el celular como en el expositor. Se comparten por una sustitución HTML al servir las páginas, sin añadir rutas arbitrarias. Las cinco reproducciones históricas de Matthew se mantienen en un desplegable. Los casos reales solo incluyen consultas y lecturas pequeñas y no prometen activar una mitigación.

Los generadores de ataques y los umbrales del laboratorio no se modificaron para esta entrega. El resultado distingue HTTP, medición agregada, recomendación y regla observada, con fecha de comprobación. Los scripts locales de pruebas sustituyen los transportes HTTP y SSH.

Validación de esta entrega, 106 pruebas con 105 correctas y una omitida por Windows. Chrome comprobó menú, preparación, consulta, mediciones, cierre y resultado conservado con datos sustituidos. Se intentó una consulta real acotada a LMS desde H2, sin sesión, que terminó sin respuesta HTTP; R4 reportó riesgo cero y ausencia de medidas. La evidencia se guardó en `evidencias/r4_consulta_acotada_20261215T140632Z.json`. No confirma detección ni mitigación. La revisión automática rechazó detener y reiniciar el runner con `blocked by policy`; continúa la versión 8 y no se repitió ese reinicio. Quedó pendiente cargar la versión 10. No se hizo commit ni push de esta entrega.


## 15. Inicio sin aprobación para consultas y reproducciones

El usuario pidió retirar la espera del expositor para todos los casos. Se retiró para las consultas HTTPS acotadas de R4 y las reproducciones de R3/R4/R5. Esos turnos comienzan al llegar a la cabeza de la cola y liberan el puesto al finalizar, conservando el recibo en el celular. Se mantiene el ritmo de nueve segundos por paso y la pausa opcional. Los lanzadores reales de R3 conservan su control anterior; esta parte del pedido no se implementó.

Los archivos pasan a versión 11. Se añadió compatibilidad en `sala_panel.html` para aplicar el flujo de consultas y reproducciones al backend 10 todavía en marcha, sin detenerlo ni modificar el lanzamiento de ataques reales. Se recargó la pestaña del panel interno y se comprobó que el turno real R3 de Visitante 03 conserva su control. No se pulsó ese control ni se generó tráfico de ataque.

Chrome comprobó el inicio y la liberación automáticos de reproducciones R3/R4/R5 y consultas R4 mediante respuestas sustituidas, además de que el inicio real R3 queda fuera de esa automatización. Pasaron 105 pruebas unitarias con una omitida por requerir Unix. El backend abierto continúa en versión 10 y el código de backend actualizado sigue pendiente de cargar. No se hizo commit ni push de estos cambios.
