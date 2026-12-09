"""Reprocesa observaciones EVE reales del 08/12 con el motor R3, con y sin la correlación por destino.

Usa switches en memoria (no toca el VNRT). El reloj del motor es la hora de cada evento + 0,2 s.
Uso: python reprocesar.py   (desde esta carpeta)
"""
import json
import sys
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

AQUI = Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI.parents[3] / "sdn-r3"))
from r3_general import GeneralR3  # noqa: E402
from r5 import SimulatedSwitch  # noqa: E402

FANIN = {"window_s": 10, "min_sources": 2, "per_source": 30, "join_s": 60, "alert_only": False}


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00").replace("+0000", "+00:00")).timestamp()


class Switch(SimulatedSwitch):
    def track(self, rule):
        pass


def correr(config, eventos, carpeta):
    reloj = [0.0]
    switches = {}
    hosts = config["hosts"]

    def request(path):
        return [{"mac": [h["mac"]], "lastSeen": int(reloj[0] * 1000),
                 "attachmentPoint": [{"switchDPID": h["switch"], "port": h["port"], "errorStatus": None}]}
                for h in hosts]

    def backend(dpid):
        return switches.setdefault(dpid, Switch(lambda: reloj[0]))

    motor = GeneralR3(config, request, carpeta, clock=lambda: reloj[0], backend=backend)
    for e in eventos:
        reloj[0] = ts(e["timestamp"]) + 0.2
        motor.process(e)
        motor.cleanup()
    motor.journal.db.close()
    return [json.loads(l) for l in (Path(carpeta) / "incidentes.jsonl").read_text(encoding="utf-8").splitlines()]


def main():
    base = json.loads((AQUI / "r3_config_desplegada.json").read_text())
    base["kea_leases"] = str(AQUI / "kea-leases4.csv")
    eventos = [json.loads(l) for l in (AQUI / "eve_r3_20261208_1611_1630.jsonl").read_text().splitlines()]
    with TemporaryDirectory() as tmp:
        antes = correr(dict(base), eventos, Path(tmp) / "a2")
        despues = correr(dict(base, fanin=FANIN), eventos, Path(tmp) / "a3")

    campana = json.loads((AQUI.parent / "campana_20261208" / "corridas_detalle.json").read_text(encoding="utf-8"))
    ventanas = [(c["id_corrida"], c["tipo"], ts(c["inicio"]) - 1, ts(c["fin"])) for c in campana]
    cap = json.loads((AQUI.parent / "capacidad_20261208" / "capacidad_detalle.json").read_text(encoding="utf-8"))
    ventanas.append(("CARGA", "carga_sintetica", ts(cap["t_inicio_carga"]), ts(cap["t_fin_carga"])))

    def corrida(d):
        t = ts(d["t_alerta"])
        return next((v[0] for v in ventanas if v[2] <= t <= v[3]), "fuera_de_corrida")

    def resumen(decisiones):
        filas = {}
        for d in decisiones:
            clave = (corrida(d), d["amenaza"], d["accion"], d["motivo"])
            filas[clave] = filas.get(clave, 0) + 1
        return [{"corrida": k[0], "amenaza": k[1], "accion": k[2], "motivo": k[3], "decisiones": n}
                for k, n in sorted(filas.items())]

    nuevas = [d for d in despues if d["amenaza"] == "ataque_coordinado"]
    sin_cambio = [{k: v for k, v in d.items() if k not in ("t_decision", "t_regla_verificada", "vence_en")}
                  for d in despues if d["amenaza"] != "ataque_coordinado"]
    previas = [{k: v for k, v in d.items() if k not in ("t_decision", "t_regla_verificada", "vence_en")}
               for d in antes]
    informe = {
        "fuente": "EVE de P03 (VM suricata), 08/12/2026 16:11:30-16:30:00 UTC, firmas 1103001/1103002/11030xx",
        "eventos": len(eventos),
        "configuracion_fanin": FANIN,
        "decisiones_a2": resumen(antes),
        "decisiones_a3": resumen(despues),
        "escaneos_y_barridos_identicos": previas == sin_cambio,
        "incidentes_coordinados": [{"corrida": corrida(d), "id_incidente": d["id_incidente"], "src_ip": d["src_ip"],
                                    "dst_ip": d["dst_ip"], "t_primer_evento": d["t_primer_evento"],
                                    "t_alerta": d["t_alerta"], "accion": d["accion"]} for d in nuevas],
        "corridas_legitimas_con_ataque_coordinado": sorted({corrida(d) for d in nuevas
                                                            if corrida(d).startswith("L")}),
    }
    (AQUI / "resultado_reproceso.json").write_text(json.dumps(informe, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(informe, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
