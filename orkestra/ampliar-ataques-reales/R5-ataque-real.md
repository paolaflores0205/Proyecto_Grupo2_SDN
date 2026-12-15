# R5 · Ataque real desde el celular (perímetro / desde Internet)

> Lee primero [`README.md`](README.md): ahí está el patrón de R3 y los 4 puntos de
> integración. Este documento es solo lo específico de R5. Owner: **Paola**.

## La idea

Que el botón de R5 del celular —**"Atacar desde Internet"** (`r5`)— lance un **ataque
real desde el exterior** (el atacante `203.0.113.2`) contra el perímetro, para que el
IDS de perímetro reaccione de verdad y **bloquee al atacante**.

- **`r5` → `r5_attack`:** en el jump host (gw `10.20.12.231`) se ejecuta
  `sudo bash ~/g2-demo/demo_attacks.sh e1`.
- R5 bloquea a `203.0.113.2` por **300 s** y **duplica en cada reincidencia**
  (600, 1200… hasta 3600 s).

> **📱 Enfoque: el celular.** El entregable es que el visitante toque el botón de R5
> en su **celular** (`r5`, con el check rojo marcado) y se dispare el ataque real desde
> el exterior. El `curl` a `/lab/run` de más abajo es **solo para probar** mientras
> desarrollas; además, la cuenta regresiva y el bloqueo del botón se ven **en el celular**.

Se reaprovechan los Python/herramientas **ya creados** en el repo:

- `modulos/r5_perimetral/app/tools/demo_attacks.sh` — lanza los ataques (perfil `e1`).
- `modulos/r5_perimetral/app/tools/demo_path.py` — abre el "camino del exterior".
- `modulos/r5_perimetral/app/tools/demo_r5.py` — operar/desbloquear R5.
- `orkestra/r5_live.py` (`Monitor`) — telemetría de R5 que el runner ya consume.
- `exterior-real/` — scripts del namespace exterior (`r5_celular.py`, activadores, etc.).

## ⚠️ Lo específico (y delicado) de R5

### 1) Necesita sudo en gw — la contraseña NUNCA va al celular ni al repo

El celular **solo manda el nombre de la acción** (`r5`). La contraseña de `sudo` la pone
el **runner en la laptop** desde una **bóveda local** (el mismo patrón que `r4_reset`,
de Matthew: `Lab6_Matthew` / `vnrt_vault`). Hay que cablear esa lectura de bóveda en el
ejecutor del runner. **Nada de contraseñas en el repo** (es público) ni en `movil.html`.

### 2) Hay que mantener abierto el "camino del exterior"

Antes del evento, y **cada ~25 min**, en app (`192.168.0.20`, carpeta `~/sdn-r5`):

```bash
python3 tools/demo_path.py apply --seconds 1500
```

Esto abre el camino temporal del exterior hacia h5. Si no está abierto, el ataque no
llega. Conviene automatizarlo o dejar un recordatorio en el panel del expositor.

### 3) Botón bloqueado + cuenta regresiva

Mientras dure el bloqueo (300 s y subiendo), el botón de R5 debe estar **deshabilitado**
y mostrar la cuenta regresiva ("El guardia todavía te recuerda: 4:32"). El estado real
de R5 se puede leer del runner (`/api/r5`, que usa `r5_live.Monitor`).

### 4) Botón "Restaurar R5" en el panel del expositor

Para desbloquear entre demos (coordinado con la lógica de R5):

```bash
python3 tools/demo_r5.py desbloquear 203.0.113.2
```

## Qué implementar (los 4 puntos)

### 1) Ejecutor en `orkestra_lab_runner.py`

Calca `_execute_r3_scan`, pero entrando al **gw** (`10.20.12.231`) y leyendo la
contraseña de sudo de la bóveda local (patrón `r4_reset`):

```python
def _execute_r5_attack():
    """Ataque desde el exterior contra el perímetro. R5 debe bloquear a 203.0.113.2."""
    started = time.monotonic()
    ok = False; summary = ""; details = {}
    try:
        pw = _leer_boveda()  # <-- igual que r4_reset; la contraseña nunca sale de la laptop
        # ejecutar con sudo en el gw (jump host)
        rc, out, err = _ssh_run(
            "10.20.12.231",
            f"echo {shlex.quote(pw)} | sudo -S bash ~/g2-demo/demo_attacks.sh e1",
            timeout=40,
        )
        ok = (rc == 0)
        summary = ("R5 ataque desde Internet (203.0.113.2): mira el panel de perímetro, "
                   "R5 debe bloquear al atacante 300 s." if ok
                   else f"No se pudo lanzar el ataque de R5: {(err or out).strip()[:120]}")
        details = {"host": "gw", "rc": rc}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error en R5: {exc}"
    finally:
        _record_result("r5_attack", started, ok, summary, details)
```

> Revisa cómo `r4_reset` (de Matthew) lee la bóveda y reusa **el mismo** mecanismo para
> `_leer_boveda()`. No inventes un formato de contraseña nuevo.

Regístralo en `LAB_ACTIONS` (línea ~383):

```python
"r5_attack": _execute_r5_attack,
```

### 2) Mapeo en `sala_movil.py` (línea 36)

```python
CASE_ACTIONS = {..., "r5": "r5_attack"}
```

Con esto el check rojo ya hace real el caso `r5`.

### 3) Texto del check en `sala_panel.html` (línea 55)

Ampliarlo a algo como: `Retos de R3, R4 y R5 con ataque real sobre el VNRT`.

### 4) Ficha de reproducción en `lab.html`

El caso `r5` ya tiene ficha en `<script id="casos-orkestra">`. Revisa que los pasos
reflejen el bloqueo de 300 s con duplicación.

## Cómo probarlo (solo para desarrollo)

Esto **no es el entregable**, es para ir probando el ejecutor sin depender del celular.
Con el camino del exterior abierto (punto 2) y la bóveda cargada:

```powershell
curl.exe --noproxy "*" -s -X POST -H "Content-Type: application/json" -d "{\"action\":\"r5_attack\"}" http://127.0.0.1:8766/lab/run
```

Mira `/api/r5` y el panel de perímetro en `lab.html` en vivo.

## Checklist R5

- [ ] `_execute_r5_attack` leyendo la bóveda **igual que `r4_reset`** (sin contraseñas en repo).
- [ ] Registrar `r5_attack` en `LAB_ACTIONS` y mapear `r5` en `CASE_ACTIONS`.
- [ ] Automatizar / recordar `demo_path.py apply --seconds 1500` cada ~25 min en app.
- [ ] Botón de R5 deshabilitado + cuenta regresiva mientras dure el bloqueo (leer `/api/r5`).
- [ ] Botón "Restaurar R5" (`demo_r5.py desbloquear 203.0.113.2`) en el panel del expositor.
- [ ] Actualizar texto del check y revisar la ficha `r5` en `lab.html`.
- [ ] Probar con `/lab/run`, luego desde el celular (reabrir la sala).

## Coordinación

- Esto toca **tu parte (R5)** y el patrón de bóveda es de **Matthew** (`r4_reset`):
  ponte de acuerdo con él para reusar el mismo mecanismo de contraseña.
- No modifiques el modo R3 ni la estructura común sin avisar a Luis.
