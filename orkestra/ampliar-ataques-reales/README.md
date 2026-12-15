# Ampliar los ataques reales desde el celular (R4 y R5)

Esta carpeta explica **la idea** y **cómo está armado hoy** para que cada compañero
extienda el modo "ataque real" de la expo a su requerimiento:

- **R4 (volumétrico / sobrecarga)** → ver [`R4-ataque-real.md`](R4-ataque-real.md)
- **R5 (perímetro / exterior)** → ver [`R5-ataque-real.md`](R5-ataque-real.md)

No hay que escribir nada "desde cero": la idea es **reaprovechar los Python ya creados**
(los módulos de R4/R5 y las herramientas `demo_*.py`) y **copiar el patrón que ya
funciona para R3**.

---

## La idea en una frase

Hoy, cuando el visitante toca un reto de **R3** en el celular y el expositor tiene
marcado el check rojo **"Retos de R3 con ataque real sobre el VNRT"**, el celular
**lanza un ataque de verdad** sobre la red: el runner entra por SSH a los hosts del
lab, ejecuta el script de ataque, y en la pantalla grande (`lab.html` en vivo) se ve
el bloqueo real. Si el check está apagado, el reto solo **reproduce** la evidencia
grabada (no toca la red).

**Queremos que ese mismo check también funcione para R4 y para R5.** La estructura ya
está hecha; falta "enchufar" el ejecutor real de cada requerimiento.

> ### 📱 El objetivo es el CELULAR
> La implementación tiene que quedar orientada a que el **visitante lance el ataque
> desde su celular** (vista `movil.html` → sala → runner), igual que R3 hoy. El botón
> del panel del expositor y el `curl` a `/lab/run` son **solo para probar** mientras
> desarrollas; **no** son el entregable. El reto termina cuando se puede tocar el botón
> en el celular (con el check rojo marcado) y se ve el ataque real + el bloqueo, y el
> celular recibe su resultado ("¡Te bloquearon en X s!").

---

## Cómo funciona hoy (el camino de un ataque real de R3)

Todo pasa por tres archivos en `orkestra/`:

| Archivo | Rol |
|---|---|
| `movil.html` | Vista del celular. Botones de ataque por requerimiento. El visitante elige un caso (`r3`, `r3sweep`, `r3group`, `r4meter`, `r4`, `r5`). |
| `sala_movil.py` | Servidor de la sala (hotspot `192.168.137.1:8767`). Maneja la cola, el turno, y decide si un caso es **real** o **reproducción**. Cuando es real, le pide al runner que ejecute la acción. |
| `orkestra_lab_runner.py` | Runner local (`127.0.0.1:8766`). Es quien **entra por SSH al lab** y ejecuta el ataque de verdad (`_ssh_run`), y reporta el resultado. |

### El flujo, paso a paso

1. El visitante toca un botón de ataque en el celular → `sala_movil.py` crea un
   "ticket" con `_make(case, ...)`.
2. En `_make`, el ticket nace **real** si se cumplen dos cosas (línea ~234):
   ```python
   live=self.live and case in CASE_ACTIONS
   ```
   es decir: el expositor marcó el check **y** el caso está mapeado a una acción real.
3. Cuando arranca el turno, el hilo lanzador (`Manager._run_attacks`) toma el ticket
   con `claim_launch()`, que devuelve la **acción** a ejecutar:
   ```python
   action = CASE_ACTIONS.get(t.case)     # p.ej. "r3" -> "r3_scan"
   ```
4. `Manager._launch(http, action)` hace `POST /lab/run {"action": action}` al runner.
5. El runner corre la función de `LAB_ACTIONS[action]` (p.ej. `_execute_r3_scan`),
   que entra por SSH, lanza el script y guarda el resultado con `_record_result(...)`.
6. El runner expone el resultado en `/lab/status`; la sala lo lee, arma el "outcome"
   real y se lo manda al celular ("¡Te bloquearon en X s!").

### Los 4 puntos donde se "enchufa" un requerimiento nuevo

Para que un caso del celular dispare un ataque real, hay que tocar **estos 4 lugares**
(usa R3 como plantilla exacta):

1. **Ejecutor en el runner** — `orkestra_lab_runner.py`
   - Escribe una función `_execute_<accion>()` calcada de `_execute_r3_scan`
     (usa `_ssh_run(mgmt_ip, comando, timeout=...)` y
     `_record_result("<accion>", started, ok, summary, details)`).
   - Regístrala en el diccionario `LAB_ACTIONS` (línea ~383).

2. **Mapeo caso → acción** — `sala_movil.py`
   - Agrega el caso a `CASE_ACTIONS` (línea 36):
     ```python
     CASE_ACTIONS = {"r3": "r3_scan", "r3sweep": "r3_sweep", "r3group": "r3_group",
                     # agrega aquí tu caso, p.ej.:
                     "r4meter": "r4_bulk", "r4": "r4_flood"}
     ```
   - El caso ya tiene que estar en la tupla `CASES` (línea 28) — R4 y R5 **ya están**.
   - **Con solo esto, el check rojo ya hace real tu caso** (por la línea del paso 2 de
     arriba). No hay que tocar la lógica de `set_live`.

3. **Texto del check** — `sala_panel.html` (línea 55)
   - Cambia el texto del checkbox para que diga qué cubre ahora, p.ej.
     "Retos de R3 y R4 con ataque real sobre el VNRT".
   - (El check ya existe y ya llama a `POST /expo/live`; no hay que cablear nada más.)

4. **Evidencia / reproducción** — `lab.html` (bloque `<script id="casos-orkestra">`)
   - Cada caso necesita su ficha (nombre + pasos) para la **reproducción** (check
     apagado) y para la pantalla de explicación del celular. R4 (`r4meter`, `r4`) y
     R5 (`r5`) ya tienen ficha; revísala y ajústala si el ataque real cambia los pasos.

> **Importante (caché del celular):** `sala_movil.py` cachea `movil.html` al abrir la
> sala. Tras cualquier cambio visible hay que **reabrir la sala** (Apagar → Usar mi
> hotspot → recargar el celular).

---

## Qué NO tocar (coordinación del equipo)

- El **modo R3** ya está hecho y probado — no lo modifiquen.
- La **estructura de la sala** (`sala_movil.py`, `movil.html`, `sala_panel.html`,
  `orkestra_lab_runner.py`) es la base común: agreguen su ejecutor y su mapeo, sin
  romper lo de R3. Si cambian algo compartido, avísenle a Luis.
- **No subir secretos** al repo (es público): contraseñas, tokens, bóvedas. La
  contraseña de sudo de R5 **nunca** va al celular ni al repo (ver doc de R5).

---

## Resumen del estado

| Req | Caso(s) en el cel | Acción real | ¿Enchufado hoy? | Quién |
|---|---|---|---|---|
| R3 | `r3`, `r3sweep`, `r3group` | `r3_scan`, `r3_sweep`, `r3_group` | ✅ Sí | Adrián + Luis |
| R4 | `r4meter`, `r4` | `r4_bulk`, `r4_flood` | ⏳ Falta ejecutor | (compañero de R4) |
| R5 | `r5` | `r5_attack` | ⏳ Falta ejecutor | Paola |
