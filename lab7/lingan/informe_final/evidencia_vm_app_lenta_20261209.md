# VM app lenta por la infraestructura — 09/12/2026

Medido desde la PC por SSH, sin cambiar nada en las VMs.

**Prueba de CPU idéntica en tres VMs** (03:2x UTC): `python3 -c 'sum(range(3000000))'`.

| VM | Tiempo real | Tiempo de CPU |
| --- | --- | --- |
| app | 11,49 s | 9,90 s |
| h1 | 0,15 s | 0,13 s |
| suricata (IDS) | 0,11 s | 0,10 s |

La misma operación tarda **~75–100 veces más en app**.

**Otros datos:**
- **Steal en app** (`/proc/stat`, `sar`): 17–25 % durante el 05–08/12; desde ~01:15 UTC del 09/12, entre 55 y 76 %. En el resto de VMs, ~1 %.
- **Efecto en R1:**
  - La sincronización del adaptador `sdn-r1` tarda 12–16 s, y el portal corta a los 15 s.
  - `/health` alterna entre 200 (12–14 s) y 503 «El control SDN no está disponible».
  - El adaptador falla cerrado (`R1 denied: InterfaceError`, `Flow query failed`): no concede permisos ante la falla.
- **Floodlight responde normal desde app:** `/wm/core/switch/all/flow/json`, 49,8 KB en 1,6 s. Lo lento es el procesamiento dentro de app.
- **Carga propia de app:** ~1 % de CPU de usuario (`sar`). El receptor de R3 usa 0,4 % y el portal 0,2 %.

**Conclusión:** la VM app recibe muy poca CPU real de su servidor físico. No es carga del software del grupo. Mientras dure, no se puede medir R1 ni R3 en app, y la demo correría riesgo. Hay que avisar al equipo docente o al soporte del VNRT.
