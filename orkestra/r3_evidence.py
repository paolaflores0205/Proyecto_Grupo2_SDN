"""Correlación de resultados con evidencia defensiva. No genera tráfico de prueba."""
from __future__ import annotations

import math
import time


CASES = {
    "r3_scan": ("escaneo_puertos", {"192.168.10.3"}),
    "r3_sweep": ("barrido_hosts", {"192.168.10.3"}),
    "r3_group": ("ataque_coordinado", {"192.168.10.2", "192.168.10.3"}),
}


def number(value):
    return type(value) in (int, float) and math.isfinite(value)


def assess(last, snapshot, now=None):
    """Solo afirma lo que confirman registros del mismo origen, caso y período.

    El código de salida del ejecutor nunca prueba detección ni mitigación. Una
    regla registrada anteriormente tampoco confirma su vigencia actual.
    """
    if not isinstance(last, dict) or last.get("action") not in CASES:
        return None
    now = time.time() if now is None else now
    kind, sources = CASES[last["action"]]
    checks = {
        "execution": "Completada" if last.get("ok") is True else "Terminó con error",
        "detection": "Sin confirmar",
        "mitigation": "Sin confirmar",
    }
    result = {"state": "unavailable", "checks": checks, "reaction_s": None,
              "summary": "Ejecución terminada. Falta confirmación de R3 y del switch."}
    start, end = last.get("started_at"), last.get("finished_at")
    if not (number(start) and number(end) and 0 < start <= end <= now + 5):
        result["summary"] = "Ejecución sin fechas completas para contrastarla con R3. Detección y mitigación sin confirmar."
        return result
    snapshot = snapshot if isinstance(snapshot, dict) else {}
    app = snapshot.get("app") or {}
    sampled = app.get("sampled_at", snapshot.get("at"))
    if not (app.get("ledger_ok") is True and number(sampled) and -5 <= now - sampled <= 20):
        checks["detection"] = "Sin lectura reciente de R3"
        return result
    # Espera una lectura posterior al final. Una muestra anterior no permite
    # interpretar como ausencia lo que quizá todavía no se había registrado.
    if sampled < end:
        result.update(state="pending", summary="Ejecución terminada. Esperando la lectura posterior de R3.")
        return result
    result["checked_at"] = sampled

    def in_run(value):
        return number(value) and start <= value <= min(end + 5, now + 1)

    def event_in_run(value):
        return number(value) and start <= value <= end

    matched = [row for row in app.get("decisions", []) if isinstance(row, dict)
               and row.get("kind") == kind and row.get("src") in sources
               and in_run(row.get("at")) and event_in_run(row.get("alert"))]
    if last["action"] == "r3_group":
        # Dos decisiones próximas en el tiempo pueden pertenecer a incidentes
        # independientes. Este caso exige un incidente común hacia el Portal.
        groups = {}
        for row in matched:
            incident = row.get("incident")
            if isinstance(incident, str) and incident and row.get("dst") == "192.168.10.10":
                groups.setdefault(incident, []).append(row)
        matched = max(groups.values(), key=lambda rows: (
            len({row["src"] for row in rows}), max(row["at"] for row in rows)), default=[])
    seen = {row["src"] for row in matched}
    if not seen:
        result.update(state="unconfirmed", summary="Ejecución completada; no se confirmó la detección ni la mitigación de este caso."
                      if last.get("ok") is True else "El ejecutor terminó con error. Sin detección ni mitigación confirmadas.")
    elif seen != sources:
        checks["detection"] = "Parcial · faltan orígenes del caso"
        result.update(state="partial", summary="R3 registró parte de los orígenes del caso. La mitigación completa sigue sin confirmar.")
    else:
        checks["detection"] = ("Confirmada en un incidente de H2 y H3" if last["action"] == "r3_group"
                               else "Confirmada en R3")
        result.update(state="detected", summary="Detección confirmada en R3. El bloqueo del caso sigue sin confirmar.")

    verified = [row for row in matched if row.get("action") == "bloqueo_verificado"
                and in_run(row.get("verified"))]
    confirmed = {row["src"] for row in verified}
    active = {row["src"] for row in verified if row.get("flow") == "active"
              and number(row.get("ends")) and row["ends"] > now}
    removed = {row["src"] for row in verified if row.get("flow") == "removed"}
    if confirmed == sources:
        checks["mitigation"] = "Registrada · estado actual sin confirmar"
        result.update(state="recorded", summary="R3 registró detección y bloqueo para este caso. Falta confirmar el estado actual de la regla.")
        latencies = [row["verified"] - row["alert"] for row in verified
                     if row["verified"] >= row["alert"]]
        if latencies:
            result["reaction_s"] = round(max(latencies), 3)
        if active == sources:
            checks["mitigation"] = ("DROP activo para H2 y H3 al comprobar el switch" if last["action"] == "r3_group"
                                     else "DROP activo al comprobar el switch")
            result.update(state="active", summary=("Detección coordinada confirmada. Se verificó una regla DROP para cada origen."
                          if last["action"] == "r3_group" else "Detección confirmada. Se verificó un DROP activo en el switch."))
        elif removed == sources:
            checks["mitigation"] = "Bloqueo registrado y regla retirada"
            result.update(state="removed", summary="Detección y bloqueo registrados. La regla ya se retiró; la recuperación del servicio requiere otra comprobación.")
    elif active:
        checks["mitigation"] = "Parcial · DROP para parte de los orígenes"
    elif any(row.get("action") == "error_mitigacion" for row in matched):
        checks["mitigation"] = "R3 registró un error de aplicación"

    # Los SYN observados son señales, no detecciones. Mostrar su cantidad ayuda
    # a explicar resultados sin convertir una observación en una amenaza.
    sensor = snapshot.get("sensor") or {}
    sensor_at = sensor.get("sampled_at", snapshot.get("at"))
    if (sensor.get("log_ok") is True and number(sensor_at)
            and -5 <= now - sensor_at <= 20 and sensor_at >= end):
        observations = [row for row in sensor.get("observations", []) if isinstance(row, dict)
                        and row.get("src") in sources and row.get("sid") == 1103001
                        and event_in_run(row.get("at"))]
        if observations:
            result["observed_destinations"] = len({row["dst"] for row in observations})
            if kind == "barrido_hosts":
                count = result["observed_destinations"]
                checks["sensor"] = f"{count} destinos TCP observados en la ejecución"
                policy = app.get("policy") or {}
                threshold, window = policy.get("host_threshold"), policy.get("window_s")
                if type(threshold) is int and type(window) is int:
                    checks["sensor"] += f" · umbral de R3 {threshold} en {window} s"
    return result


def mobile_result(last, evidence):
    """Resumen público sin stdout, direcciones de gestión ni tiempos inventados."""
    evidence = evidence if isinstance(evidence, dict) else {}
    reaction = evidence.get("reaction_s")
    duration = last.get("elapsed_s")
    return {
        "name": "Resultado del VNRT", "live": True, "date": last.get("ts"),
        "outcome": evidence.get("summary", "Ejecución terminada. Detección y mitigación sin confirmar."),
        "reaction": evidence.get("reaction")
                    or (f"{reaction:g} s de la alerta a la regla verificada" if number(reaction)
                        else "Sin tiempo de mitigación confirmado"),
        "execution_time": f"{duration:g} s de ejecución" if number(duration) else "Tiempo de ejecución no disponible",
        "verification": {"checked_at": evidence.get("checked_at"), "checks": evidence.get("checks", {
            "execution": "Completada" if last.get("ok") is True else "Terminó con error",
            "detection": "Sin confirmar", "mitigation": "Sin confirmar"})},
    }
