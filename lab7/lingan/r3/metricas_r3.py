"""Calcula métricas R3 a partir de corridas etiquetadas y decisiones JSONL."""

import argparse
from collections import defaultdict
import json
from math import ceil
from pathlib import Path
from statistics import mean

from resumir_flows import instante


def leer_jsonl(ruta):
    with ruta.open(encoding="utf-8") as archivo:
        for numero, linea in enumerate(archivo, start=1):
            if not linea.strip():
                continue
            try:
                dato = json.loads(linea)
                if not isinstance(dato, dict):
                    raise ValueError("se esperaba un objeto")
            except ValueError as error:
                raise ValueError(f"{ruta.name}, línea {numero}: {error}") from error
            yield dato


def proporcion(numerador, denominador):
    return {
        "numerador": numerador,
        "denominador": denominador,
        "proporcion": numerador / denominador if denominador else None,
    }


def latencias(tiempos):
    ordenados = sorted(tiempos)
    return {
        "n": len(ordenados),
        "media_ms": round(mean(ordenados), 3) if ordenados else None,
        "p95_ms": round(ordenados[ceil(0.95 * len(ordenados)) - 1], 3) if ordenados else None,
    }


def milisegundos(inicio, fin):
    return (fin - inicio).total_seconds() * 1_000


def calcular(corridas, decisiones):
    por_incidente = defaultdict(list)
    por_decision = {}
    for decision in decisiones:
        clave = decision["id_decision"]
        if decision["version_esquema"] != 1:
            raise ValueError(f"versión de esquema no admitida en {clave}")
        if clave in por_decision:
            if por_decision[clave] != decision:
                raise ValueError(f"datos incompatibles para la decisión {clave}")
            continue
        por_decision[clave] = decision
        por_incidente[decision["id_incidente"]].append(decision)

    asignados = set()
    ids_corrida = set()
    por_amenaza = defaultdict(list)
    legitimas = []
    for corrida in corridas:
        clave = corrida["id_corrida"]
        inicio, fin = instante(corrida["inicio"]), instante(corrida["fin"])
        if clave in ids_corrida or fin <= inicio:
            raise ValueError(f"corrida duplicada o intervalo inválido: {clave}")
        ids_corrida.add(clave)
        vinculados = corrida["incidentes"]
        if not isinstance(vinculados, list) or any(id_ not in por_incidente for id_ in vinculados):
            raise ValueError(f"lista de incidentes inválida o incidente desconocido en {clave}")
        if len(set(vinculados)) != len(vinculados) or asignados.intersection(vinculados):
            raise ValueError(f"incidente asignado más de una vez: {clave}")
        asignados.update(vinculados)

        eventos = [r for incidente in vinculados for r in por_incidente[incidente]]
        for evento in eventos:
            alerta = instante(evento["t_alerta"])
            decision = instante(evento["t_decision"])
            if not inicio <= alerta <= fin or decision < alerta:
                raise ValueError(f"marcas temporales incompatibles en {evento['id_decision']}")
            if evento["accion"] == "bloqueo_verificado":
                verificada = instante(evento["t_regla_verificada"])
                if verificada < decision:
                    raise ValueError(f"regla verificada antes de la decisión en {evento['id_decision']}")

        if corrida["tipo"] == "legitima":
            legitimas.append(eventos)
        elif corrida["tipo"] == "positiva" and corrida["amenaza"]:
            por_amenaza[corrida["amenaza"]].append((inicio, eventos))
        else:
            raise ValueError(f"tipo o amenaza inválidos en {clave}")

    resumen = {}
    for amenaza, pruebas in sorted(por_amenaza.items()):
        deteccion = []
        mitigacion = []
        for inicio, eventos in pruebas:
            coinciden = [r for r in eventos if r["amenaza"] == amenaza]
            if coinciden:
                primera_alerta = min(instante(r["t_alerta"]) for r in coinciden)
                deteccion.append(milisegundos(inicio, primera_alerta))
            bloqueos = [r for r in coinciden if r["accion"] == "bloqueo_verificado"]
            if bloqueos:
                primero = min(bloqueos, key=lambda r: instante(r["t_regla_verificada"]))
                mitigacion.append(milisegundos(
                    instante(primero["t_alerta"]), instante(primero["t_regla_verificada"])
                ))
        resumen[amenaza] = {
            "deteccion": proporcion(len(deteccion), len(pruebas)),
            "mitigacion_verificada": proporcion(len(mitigacion), len(pruebas)),
            "tiempo_deteccion": latencias(deteccion),
            "tiempo_mitigacion": latencias(mitigacion),
        }

    incidentes_legitimos = {r["id_incidente"] for eventos in legitimas for r in eventos}
    return {
        "por_amenaza": resumen,
        "corridas_legitimas_con_alerta": proporcion(sum(bool(r) for r in legitimas), len(legitimas)),
        "corridas_legitimas_con_bloqueo": proporcion(
            sum(any(r["accion"] == "bloqueo_verificado" for r in eventos) for eventos in legitimas),
            len(legitimas),
        ),
        "incidentes_en_corridas_legitimas": proporcion(len(incidentes_legitimos), len(asignados)),
        "incidentes_sin_corrida": sorted(set(por_incidente) - asignados),
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("corridas", type=Path)
    cli.add_argument("incidentes", type=Path)
    args = cli.parse_args()
    try:
        informe = calcular(leer_jsonl(args.corridas), leer_jsonl(args.incidentes))
    except (KeyError, OSError, TypeError, ValueError) as error:
        cli.error(str(error))
    print(json.dumps(informe, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
