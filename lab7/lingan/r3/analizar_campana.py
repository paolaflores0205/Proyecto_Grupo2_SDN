"""Une corridas, incidentes, reglas y recursos de una campaña R3 y calcula las métricas.

Uso: python analizar_campana.py <carpeta_campaña>
Escribe en la carpeta: corridas.jsonl, decisiones.jsonl y resumen.json.
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

from metricas_r3 import calcular


def t(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def jsonl(ruta):
    filas = []
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        if linea.startswith("{"):
            try:
                filas.append(json.loads(linea))
            except ValueError:
                pass
    return filas


NO_NTP = {"h4", "h5"}


def iso(x):
    return datetime.fromtimestamp(x, timezone.utc).isoformat().replace("+00:00", "Z")


def p95(xs):
    xs = sorted(xs)
    return xs[max(0, -(-95 * len(xs) // 100) - 1)] if xs else None


def main():
    carpetas = [Path(a) for a in sys.argv[1:]]
    d = carpetas[0]
    detalle, decisiones = [], []
    for c in carpetas:
        off = json.loads((c / "desfases_reloj.json").read_text())
        for fila in json.loads((c / "corridas_detalle.json").read_text(encoding="utf-8")):
            # Inicio en el reloj NTP (el del IDS): h1-h3 están sincronizados por NTP;
            # h4 y h5 no, y se corrigen con el desfase medido frente al IDS.
            t0 = fila["resultado_agente"].get("t_inicio")
            if t0 is not None:
                if fila["origen"] in NO_NTP:
                    # El desfase por SSH tiene un error de decenas de ms: se adelanta el inicio
                    # 1 s para asignar sus incidentes, y su tiempo de detección no se informa.
                    t0 -= off[fila["origen"]] - off["ids"] + 1.0
                ventana = t(fila["fin"]) - t(fila["inicio"])
                fila["inicio"], fila["fin"] = iso(t0), iso(t0 + ventana)
            detalle.append(fila)
        decisiones += jsonl(c / "incidentes_crudos.jsonl")
    por_corrida, sin_corrida = {c["id_corrida"]: [] for c in detalle}, []
    for r in decisiones:
        ta = t(r["t_alerta"])
        c = next((c for c in detalle if t(c["inicio"]) <= ta <= t(c["fin"])), None)
        (por_corrida[c["id_corrida"]] if c else sin_corrida).append(r)

    # Métricas con metricas_r3 (solo positivas y legítimas; las de umbral se informan aparte).
    corridas = []
    for c in detalle:
        if c["tipo"] in ("positiva", "legitima"):
            ids = sorted({r["id_incidente"] for r in por_corrida[c["id_corrida"]]})
            corridas.append({"id_corrida": c["id_corrida"], "tipo": c["tipo"], "amenaza": c["amenaza"],
                             "inicio": c["inicio"], "fin": c["fin"], "incidentes": ids})
    asignadas = [r for c in corridas for i in c["incidentes"] for r in decisiones if r["id_incidente"] == i]
    (d / "corridas.jsonl").write_text("".join(json.dumps(c, ensure_ascii=False) + "\n" for c in corridas), encoding="utf-8")
    (d / "decisiones.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in decisiones), encoding="utf-8")
    metricas = calcular(corridas, asignadas)
    # Tiempo de detección (inicio del ataque -> alerta) solo con atacantes sincronizados por NTP.
    for amenaza, datos in metricas["por_amenaza"].items():
        xs = []
        for c in detalle:
            if c["tipo"] == "positiva" and c["amenaza"] == amenaza and c["origen"] not in NO_NTP:
                al = [t(r["t_alerta"]) for r in por_corrida[c["id_corrida"]] if r["amenaza"] == amenaza]
                if al:
                    xs.append(round((min(al) - t(c["inicio"])) * 1000, 1))
        datos["tiempo_deteccion"] = {"n": len(xs), "mediana_ms": median(xs) if xs else None,
                                     "max_ms": max(xs, default=None), "nota": "solo atacantes con NTP (h1-h3)"}

    # Reglas observadas en los switches (prioridad 30000).
    vistas = {}
    for fila in [f for c in carpetas for f in jsonl(c / "reglas_sw2_sw3.jsonl")]:
        for regla in fila["reglas"]:
            if "match" in regla:
                clave = (fila["switch"], json.dumps(regla["match"], sort_keys=True))
                a, b = vistas.get(clave, (fila["t"], fila["t"]))
                vistas[clave] = (min(a, fila["t"]), max(b, fila["t"]))
    reglas = [{"switch": "sw" + str(int(s, 16)), "match": json.loads(m), "primera_vista": round(a, 3),
               "ultima_vista": round(b, 3), "vida_observada_s": round(b - a, 1)} for (s, m), (a, b) in sorted(vistas.items(), key=lambda x: x[1][0])]

    # Tiempos por tramo de las decisiones con bloqueo verificado.
    bloqueos = [r for r in asignadas if r["accion"] == "bloqueo_verificado"]
    tramo = lambda a, b: [round((t(r[b]) - t(r[a])) * 1000, 1) for r in bloqueos]
    tiempos = {}
    for nombre, (a, b) in {"primer_evento_a_alerta": ("t_primer_evento", "t_alerta"),
                           "alerta_a_decision": ("t_alerta", "t_decision"),
                           "decision_a_regla": ("t_decision", "t_regla_verificada"),
                           "alerta_a_regla": ("t_alerta", "t_regla_verificada")}.items():
        xs = tramo(a, b)
        tiempos[nombre] = {"n": len(xs), "mediana_ms": median(xs) if xs else None, "p95_ms": p95(xs),
                           "min_ms": min(xs, default=None), "max_ms": max(xs, default=None)}

    def recursos(nombre):
        filas = jsonl(d / nombre)
        out = {}
        for u in [k for k in (filas[0] if filas else {}) if k != "t"]:
            cpu = [f[u]["cpu_pct"] for f in filas if f.get(u, {}).get("cpu_pct") is not None]
            rss = [f[u]["rss_kib"] for f in filas if "rss_kib" in f.get(u, {})]
            out[u] = {"muestras": len(cpu), "cpu_pct_mediana": median(cpu) if cpu else None,
                      "cpu_pct_max": max(cpu, default=None), "rss_mib_max": round(max(rss) / 1024, 1) if rss else None}
        return out

    por_id = {}
    for c in detalle:
        rs = por_corrida[c["id_corrida"]]
        por_id[c["id_corrida"]] = {
            "tipo": c["tipo"], "amenaza_esperada": c["amenaza"], "origen": c["origen"], "modo": c["modo"],
            "inicio": c["inicio"], "agente": c["resultado_agente"], "continuidad": c["continuidad"],
            "decisiones": [{k: r[k] for k in ("amenaza", "accion", "motivo", "dst_ip", "switch", "puerto",
                                                "t_alerta", "t_regla_verificada", "vence_en")} for r in rs]}
    resumen = {"metricas": metricas, "tiempos_bloqueo": tiempos, "reglas_observadas": reglas,
               "recursos": {"app": recursos("recursos_app.jsonl"), "ids": recursos("recursos_ids.jsonl")},
               "decisiones_sin_corrida": sin_corrida, "corridas": por_id}
    (d / "resumen.json").write_text(json.dumps(resumen, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: resumen[k] for k in ("metricas", "tiempos_bloqueo", "recursos")}, ensure_ascii=False, indent=1))
    for cid, c in por_id.items():
        print(cid, c["tipo"], c["origen"], c["modo"], "cont=" + c["continuidad"]["portal_http"],
              [(x["amenaza"], x["accion"], x["motivo"]) for x in c["decisiones"]])
    print("reglas:", [(r["switch"], r["match"].get("ipv4_src"), r["match"].get("ipv4_dst"), r["vida_observada_s"]) for r in reglas])
    print("sin corrida:", len(sin_corrida))


if __name__ == "__main__":
    main()
