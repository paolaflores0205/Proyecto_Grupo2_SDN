"""Resultados de las corridas de R3 A3 «todos a uno» (campana_fanin.py).

Uso: python analizar_fanin.py <carpeta_campaña>
Escribe en la carpeta: corridas.jsonl, decisiones.jsonl y resumen.json.
"""
import json
import sys
from datetime import datetime
from pathlib import Path
from statistics import median

from analizar_campana import iso, jsonl, p95, t
from metricas_r3 import calcular

AMENAZA = "ataque_coordinado"


def estad(xs):
    return {"n": len(xs), "mediana_ms": median(xs) if xs else None, "p95_ms": p95(xs),
            "min_ms": min(xs, default=None), "max_ms": max(xs, default=None)}


def main():
    d = Path(sys.argv[1])
    detalle = json.loads((d / "corridas_detalle.json").read_text(encoding="utf-8"))
    decisiones = jsonl(d / "incidentes_crudos.jsonl")
    por_corrida, sin_corrida = {c["id_corrida"]: [] for c in detalle}, []
    for r in decisiones:
        c = next((c for c in detalle if t(c["inicio"]) <= t(r["t_alerta"]) <= t(c["fin"])), None)
        (por_corrida[c["id_corrida"]] if c else sin_corrida).append(r)

    ip = {"h1": "192.168.10.1", "h2": "192.168.10.2", "h3": "192.168.10.3"}
    filas, deteccion, alerta_decision, primer_alerta, decision_regla, alerta_regla = {}, [], [], [], [], []
    for c in detalle:
        rs = por_corrida[c["id_corrida"]]
        coord = [r for r in rs if r["amenaza"] == AMENAZA]
        bots = c.get("bots", {}).get("origenes", c["origenes"] if c["amenaza"] else [])
        esperados = {ip[h] for h in bots}
        vistos = {r["src_ip"] for r in coord}
        # Un bot que sigue bloqueado por una regla anterior ya está contenido: R3 no lo reprocesa.
        if coord:
            t_al = min(t(r["t_alerta"]) for r in coord)
            contenidos = {r["src_ip"] for r in decisiones if r["src_ip"] in esperados - vistos
                          and r["accion"] == "bloqueo_verificado"
                          and t(r["t_regla_verificada"]) <= t_al <= t(r["vence_en"])}
        else:
            contenidos = set()
        agentes = c["resultado_agentes"]
        testigos = {k: {"solicitudes": v.get("solicitudes"), "http_200": v.get("http_200"), "otros": v.get("otros")}
                    for k, v in agentes.items()}
        ok = (vistos | contenidos) == esperados and not vistos - esperados if c["amenaza"] else not coord
        filas[c["id_corrida"]] = {
            "tipo": c["tipo"], "amenaza_esperada": c["amenaza"], "origenes": c["origenes"], "bots": sorted(bots),
            "inicio": c["inicio"], "resultado": "correcto" if ok else "incorrecto",
            "bots_ya_contenidos": sorted(contenidos),
            "incidentes": sorted({r["id_incidente"] for r in coord}),
            "decisiones": [{k: r.get(k) for k in ("id_decision", "amenaza", "src_ip", "dst_ip", "switch", "puerto",
                                                   "accion", "motivo", "t_primer_evento", "t_alerta", "t_decision",
                                                   "t_regla_verificada", "vence_en")} for r in rs],
            "solicitudes_por_agente": testigos}
        if coord and c["tipo"] in ("positiva", "umbral"):
            # Detección = arranque real de los bots -> alerta (h1-h3 con NTP).
            # En CAP los bots son los agentes "bot_hN"; en el resto, los participantes.
            claves = {"bot_" + h for h in bots} if "bots" in c else set(bots)
            arranque = min(v["t_inicio"] for k, v in agentes.items() if k in claves and "t_inicio" in v)
            deteccion.append(round((min(t(r["t_alerta"]) for r in coord) - arranque) * 1000, 1))
            for r in coord:
                primer_alerta.append(round((t(r["t_alerta"]) - t(r["t_primer_evento"])) * 1000, 1))
                alerta_decision.append(round((t(r["t_decision"]) - t(r["t_alerta"])) * 1000, 1))
                if r.get("t_regla_verificada"):
                    decision_regla.append(round((t(r["t_regla_verificada"]) - t(r["t_decision"])) * 1000, 1))
                    alerta_regla.append(round((t(r["t_regla_verificada"]) - t(r["t_alerta"])) * 1000, 1))

    # Métricas formales (positivas y legítimas) con metricas_r3.
    corridas = [{"id_corrida": c["id_corrida"], "tipo": c["tipo"], "amenaza": c["amenaza"],
                 "inicio": c["inicio"], "fin": c["fin"],
                 "incidentes": sorted({r["id_incidente"] for r in por_corrida[c["id_corrida"]]})}
                for c in detalle if c["tipo"] in ("positiva", "legitima")]
    asignadas = [r for c in corridas for i in c["incidentes"] for r in decisiones if r["id_incidente"] == i]
    (d / "corridas.jsonl").write_text("".join(json.dumps(c, ensure_ascii=False) + "\n" for c in corridas), encoding="utf-8")
    (d / "decisiones.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in decisiones), encoding="utf-8")
    metricas = calcular(corridas, asignadas)

    vistas, instancias = {}, {}
    for f in jsonl(d / "reglas_sw2_sw3.jsonl"):
        for r in f["reglas"]:
            if "match" not in r:
                continue
            base = (f["switch"], json.dumps(r["match"], sort_keys=True))
            # Cada instalación es una instancia: se separan cuando la regla dejó de verse > 3 s.
            n = instancias.get(base, 0)
            if n and f["t"] - vistas[base + (n,)]["b"] > 3:
                n += 1
            instancias[base] = n = n or 1
            clave = base + (n,)
            v = vistas.setdefault(clave, {"a": f["t"], "b": f["t"], "paquetes": 0, "hard": None})
            v["a"], v["b"] = min(v["a"], f["t"]), max(v["b"], f["t"])
            v["paquetes"] = max(v["paquetes"], int(r.get("packetCount", 0) or 0))
            v["hard"] = r.get("hardTimeoutSec", v["hard"])
    reglas = [{"switch": "sw" + str(int(s, 16)), "match": json.loads(m), "hard_timeout_s": v["hard"],
               "vida_observada_s": round(v["b"] - v["a"], 1), "paquetes_descartados": v["paquetes"],
               "primera_vista": iso(v["a"])} for (s, m, _), v in sorted(vistas.items(), key=lambda x: x[1]["a"])]

    def recursos(nombre):
        fs = jsonl(d / nombre); out = {}
        for u in [k for k in (fs[0] if fs else {}) if k != "t"]:
            cpu = [f[u]["cpu_pct"] for f in fs if f.get(u, {}).get("cpu_pct") is not None]
            rss = [f[u]["rss_kib"] for f in fs if "rss_kib" in f.get(u, {})]
            out[u] = {"muestras": len(cpu), "cpu_pct_mediana": median(cpu) if cpu else None,
                      "cpu_pct_max": max(cpu, default=None), "rss_mib_max": round(max(rss) / 1024, 1) if rss else None}
        return out

    resumen = {
        "corridas_correctas": sum(f["resultado"] == "correcto" for f in filas.values()), "corridas": len(filas),
        "metricas": metricas,
        "tiempos": {"arranque_bots_a_alerta": estad(deteccion), "primer_evento_a_alerta": estad(primer_alerta),
                    "alerta_a_decision": estad(alerta_decision), "decision_a_regla": estad(decision_regla),
                    "alerta_a_regla": estad(alerta_regla)},
        "reglas_observadas": reglas, "decisiones_sin_corrida": sin_corrida,
        "recursos": {"app": recursos("recursos_app.jsonl"), "ids": recursos("recursos_ids.jsonl")},
        "por_corrida": filas}
    (d / "resumen.json").write_text(json.dumps(resumen, ensure_ascii=False, indent=1), encoding="utf-8")
    for cid, f in filas.items():
        print(f"{cid:4} {f['tipo']:9} bots={','.join(f['bots']) or '-':9} {f['resultado']:10}",
              ("ya contenidos: " + ",".join(f["bots_ya_contenidos"])) if f["bots_ya_contenidos"] else "",
              [(x["src_ip"], x["amenaza"], x["accion"], x["motivo"]) for x in f["decisiones"]])
        for k, v in f["solicitudes_por_agente"].items():
            print(f"       {k:10} {v['http_200']}/{v['solicitudes']} HTTP 200 {v['otros'] or ''}")
    print(json.dumps({k: resumen[k] for k in ("corridas_correctas", "corridas", "tiempos", "recursos")},
                     ensure_ascii=False, indent=1))
    for r in reglas:
        print("regla", r["switch"], r["match"].get("ipv4_src"), "->", r["match"].get("ipv4_dst"), "hard", r["hard_timeout_s"],
              "vida", r["vida_observada_s"], "s, paquetes", r["paquetes_descartados"], r["primera_vista"][11:19])
    print("sin corrida:", len(sin_corrida))


if __name__ == "__main__":
    main()
