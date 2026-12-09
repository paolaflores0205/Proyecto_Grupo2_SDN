"""Reprocesa la campaña A3 en observación del 08/12 (17:58-18:10 UTC) con el código corregido.

Compara, por corrida, las decisiones del receptor en servicio (A3 inicial) con las del código
que cuenta conexiones por puerto de origen. Switches y Device Manager en memoria: la
verificación de identidad del VNRT no se reproduce aquí.
Uso: python reprocesar_observacion.py   (desde esta carpeta)
"""
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from reprocesar import correr, ts

AQUI = Path(__file__).resolve().parent
CAMPANA = AQUI.parent / "campana_fanin_20261208_obs"
FANIN = {"window_s": 10, "min_sources": 2, "per_source": 30, "join_s": 60, "alert_only": True}


def main():
    base = json.loads((AQUI / "r3_config_desplegada.json").read_text())
    base.update(kea_leases=str(AQUI / "kea-leases4_1810.csv"), fanin=FANIN, device_max_age_s=3600)
    eventos = [json.loads(l) for l in (AQUI / "eve_r3_20261208_1758_1810.jsonl").read_text().splitlines()]
    with TemporaryDirectory() as tmp:
        nuevas = correr(base, eventos, Path(tmp) / "a3")
    vivo = [json.loads(l) for l in (CAMPANA / "incidentes_crudos.jsonl").read_text(encoding="utf-8").splitlines()]
    corridas = json.loads((CAMPANA / "corridas_detalle.json").read_text(encoding="utf-8"))

    def corrida(d):
        t = ts(d["t_alerta"])
        return next((c["id_corrida"] for c in corridas if ts(c["inicio"]) <= t <= ts(c["fin"])), "fuera_de_corrida")

    def por_corrida(decisiones):
        filas = {}
        for d in decisiones:
            filas.setdefault(corrida(d), []).append(d)
        return {k: {"incidentes": len({d["id_incidente"] for d in v}), "decisiones": len(v),
                    "origenes": dict(Counter(d["src_ip"] for d in v)),
                    "primera_alerta": min(d["t_alerta"] for d in v)} for k, v in filas.items()}

    informe = {
        "fuente": "EVE de P03 (VM suricata), 08/12/2026 17:58-18:10 UTC, con src_port",
        "eventos": len(eventos),
        "configuracion_fanin": FANIN,
        "receptor_en_servicio": por_corrida(vivo),
        "codigo_corregido": por_corrida(nuevas),
        "motivos_codigo_corregido": dict(Counter(d["motivo"] for d in nuevas)),
    }
    (AQUI / "resultado_reproceso_observacion.json").write_text(json.dumps(informe, ensure_ascii=False, indent=1),
                                                                encoding="utf-8")
    print(json.dumps(informe, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
