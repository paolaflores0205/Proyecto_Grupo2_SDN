# R4 · Ataque real desde el celular (sobrecarga / volumétrico)

> Lee primero [`README.md`](README.md): ahí está el patrón de R3 y los 4 puntos de
> integración. Este documento es solo lo específico de R4.

## La idea

Que los dos botones de R4 del celular —**"Saturar la red"** (`r4meter`) y
**"Ráfaga"** (`r4`)— generen **tráfico real** hacia h5, para que el módulo R4
reaccione de verdad:

- **`r4meter` → `r4_bulk`:** `iperf3` de ~18 Mb/s desde **h2 → h5**. R4 debe aplicar un
  **METER de 5 Mb/s** (recorta el ancho de banda).
- **`r4` → `r4_flood`:** `iperf3` de paquetes chicos (64 B) desde h2. R4 debe aplicar
  **DROP** (corta la ráfaga).

> **📱 Enfoque: el celular.** El entregable es que el visitante toque el botón de R4
> en su **celular** (`r4meter` / `r4`, con el check rojo marcado) y se dispare el ataque
> real. El `curl` a `/lab/run` de más abajo es **solo para probar** mientras desarrollas.

El "ataque" de R4 **no es un script nuevo**: es `iperf3` (ya instalado en h2). Lo que
hay que reaprovechar es el **módulo de defensa R4** que ya existe en el repo para
verificar/entender la reacción:

- `modulos/r4_volumetrico/app/sdn_r4.py` — lógica principal de R4.
- `modulos/r4_volumetrico/app/r4_adaptive.py` — adaptación/escalado.
- `modulos/r4_volumetrico/app/test_r4_*.py` — pruebas que documentan el comportamiento.

## ⚠️ Bloqueo que hay que resolver antes

Verificado el 15/12/2026 desde la laptop del expositor:

1. **`iperf3` está instalado en h2** ✅ (`/usr/bin/iperf3`).
2. **NO hay servidor `iperf3` en h5** ❌ (puerto `192.168.10.101:5201` cerrado).
   El ataque `iperf3` **necesita un servidor escuchando en h5**, si no, falla.
3. **El runner no conoce la IP de gestión de h5.** `HOST_MAP` en
   `orkestra_lab_runner.py` (línea ~66) solo tiene `h1`/`h2`/`h3`. Para que el runner
   arranque/pare el servidor en h5 por SSH, hay que **agregar h5 a `HOST_MAP`** con su
   IP de gestión (el equivalente a `192.168.0.22` de h2). **Esa IP hay que conseguirla**
   (de la topología / del compañero que montó el lab).
4. Confirmar que **R4 esté activo (enforce)** durante la expo, si no, no habrá METER/DROP.

Dos caminos para el servidor de h5:
- **(A) Autónomo:** el runner, antes de cada ataque, hace `iperf3 -s` en h5 por SSH y lo
  apaga al terminar. Necesita la IP de gestión de h5 (punto 3).
- **(B) Manual:** alguien deja `iperf3 -s` corriendo en h5 antes de la expo, y el runner
  solo lanza el cliente desde h2.

## Qué implementar (los 4 puntos)

### 1) Ejecutores en `orkestra_lab_runner.py`

Calca `_execute_r3_scan`. Ejemplo para el METER (camino A, autónomo):

```python
H5_MGMT = "192.168.0.XX"   # <-- IP de gestión real de h5 (agrégala a HOST_MAP)
H5_DATA = "192.168.10.101" # LMS / destino del tráfico

def _execute_r4_bulk():
    """iperf3 ~18 Mb/s h2 -> h5. R4 debe aplicar METER de 5 Mb/s."""
    started = time.monotonic()
    ok = False; summary = ""; details = {}
    try:
        # (A) arrancar servidor en h5 en segundo plano
        _ssh_run(H5_MGMT, "pkill -f 'iperf3 -s'; nohup iperf3 -s -1 >/dev/null 2>&1 &", timeout=10)
        # cliente desde h2 hacia h5 (18 Mb/s, 10 s)
        rc, out, err = _ssh_run(
            HOST_MAP["h2"]["mgmt"],
            f"iperf3 -c {H5_DATA} -b 18M -t 10",
            timeout=25,
        )
        ok = (rc == 0)
        summary = ("R4 carga 18 Mb/s h2->h5: mira el panel R4, debe aplicar METER de 5 Mb/s."
                   if ok else f"No se pudo lanzar iperf3: {(err or out).strip()[:120]}")
        details = {"host": "h2", "rc": rc}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error en R4 bulk: {exc}"
    finally:
        _record_result("r4_bulk", started, ok, summary, details)


def _execute_r4_flood():
    """iperf3 de paquetes chicos (64 B) h2 -> h5. R4 debe aplicar DROP."""
    started = time.monotonic()
    ok = False; summary = ""; details = {}
    try:
        _ssh_run(H5_MGMT, "pkill -f 'iperf3 -s'; nohup iperf3 -s -1 >/dev/null 2>&1 &", timeout=10)
        rc, out, err = _ssh_run(
            HOST_MAP["h2"]["mgmt"],
            f"iperf3 -c {H5_DATA} -u -l 64 -b 50M -t 10",  # UDP, paquetes de 64 B
            timeout=25,
        )
        ok = (rc == 0)
        summary = ("R4 ráfaga de paquetes chicos h2->h5: mira el panel R4, debe aplicar DROP."
                   if ok else f"No se pudo lanzar la ráfaga: {(err or out).strip()[:120]}")
        details = {"host": "h2", "rc": rc}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        summary = f"Error en R4 flood: {exc}"
    finally:
        _record_result("r4_flood", started, ok, summary, details)
```

> Los flags exactos de `iperf3` (ancho, duración, UDP vs TCP) hay que afinarlos contra
> los umbrales reales de R4 — revisa `sdn_r4.py` / `r4_adaptive.py` para los límites.

Regístralos en `LAB_ACTIONS` (línea ~383):

```python
"r4_bulk": _execute_r4_bulk,
"r4_flood": _execute_r4_flood,
```

Y agrega h5 a `HOST_MAP` (línea ~66) con su IP de gestión.

### 2) Mapeo en `sala_movil.py` (línea 36)

```python
CASE_ACTIONS = {"r3": "r3_scan", "r3sweep": "r3_sweep", "r3group": "r3_group",
                "r4meter": "r4_bulk", "r4": "r4_flood"}
```

Con esto, el check rojo ya hace reales los dos casos de R4 (`r4meter`, `r4`).

### 3) Texto del check en `sala_panel.html` (línea 55)

Cámbialo a algo como: `Retos de R3 y R4 con ataque real sobre el VNRT`.

### 4) Fichas de reproducción en `lab.html`

Los casos `r4meter` y `r4` ya tienen ficha en `<script id="casos-orkestra">`. Revisa
que los pasos describan bien lo que pasa (METER / DROP) para la pantalla de explicación
del celular.

## Cómo probarlo (solo para desarrollo)

Esto **no es el entregable**, es para ir probando el ejecutor sin depender del celular.
El runner expone el panel del expositor; puedes disparar la acción directo:

```powershell
curl.exe --noproxy "*" -s -X POST -H "Content-Type: application/json" -d "{\"action\":\"r4_bulk\"}" http://127.0.0.1:8766/lab/run
```

Luego mira `/lab/status` y el panel R4 en `lab.html` en vivo.

## Checklist R4

- [ ] Conseguir la **IP de gestión de h5** y agregarla a `HOST_MAP`.
- [ ] Decidir camino (A) autónomo o (B) servidor manual en h5.
- [ ] `_execute_r4_bulk` y `_execute_r4_flood` + registrarlos en `LAB_ACTIONS`.
- [ ] Afinar flags de `iperf3` contra los umbrales reales de R4.
- [ ] Agregar `r4meter`/`r4` a `CASE_ACTIONS`.
- [ ] Confirmar que R4 esté en **enforce** durante la expo.
- [ ] Actualizar texto del check y revisar fichas en `lab.html`.
- [ ] Probar con `/lab/run`, luego desde el celular (reabrir la sala).
