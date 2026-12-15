"""Proyección defensiva de R4 para un par de equipos, sin modificar el laboratorio."""
import math


def finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def observe(samples, host, destination, start, end, now):
    def fresh(key):
        at, data = samples.get(key, (0, None))
        return (at, data) if finite(at) and finite(now) and -4 <= now-at <= 20 else (None, None)

    out = {"checked_at": now, "origin": host.upper(), "dest": destination,
           "port": None, "service": None, "events": [], "ids": None,
           "rule": {"state": "unknown", "action": None}, "recommendation": None}
    at, ports = fresh("ports")
    key = {"h1": "2.3", "h2": "2.4", "h3": "2.5"}.get(host)
    pair = ports.get(key) if isinstance(ports, dict) else None
    if isinstance(pair, list) and len(pair) >= 2 and all(finite(v) and v >= 0 for v in pair[:2]):
        out["port"] = {"at": at, "rx_mbps": pair[0]*8e-6, "tx_mbps": pair[1]*8e-6}
    at, services = fresh("services")
    row = services.get(destination) if isinstance(services, dict) else None
    if (isinstance(row, list) and len(row) >= 3 and all(finite(v) and v >= 0 for v in row[:3])
            and row[0] <= 100):
        out["service"] = {"at": at, "risk": row[0], "mbps": row[1], "pps": row[2]}
    at, engine = fresh("engine")
    row = engine.get(destination) if isinstance(engine, dict) else None
    if (isinstance(row, dict) and now-at <= 12
            and row.get("recommended_action") in ("NONE", "METER", "DROP")):
        out["recommendation"] = row["recommended_action"]
        metrics = [row.get(k) for k in ("risk_score", "tx_mbps", "tx_pps")]
        if (all(finite(v) and v >= 0 for v in metrics) and metrics[0] <= 100
                and (not out["service"] or at >= out["service"]["at"])):
            out["service"] = {"at": at, "risk": metrics[0], "mbps": metrics[1], "pps": metrics[2]}
    at, defense = fresh("defense")
    measure = next((r for r in defense or [] if isinstance(r, list) and len(r) == 4
                    and r[:2] == [host, destination] and r[2] in ("meter", "drop")
                    and finite(r[3]) and r[3] > max(0, now-at)), None)
    flow_at, flows = fresh("flows")
    if measure:
        action = measure[2].upper()
        # Prioridades de R4 de la configuración del proyecto. Una coincidencia
        # con DROP de R3 o una regla sin destino concreto no confirma R4.
        priority = {"METER": 1550, "DROP": 1600}[action]
        rule = next((r for r in (flows or {}).get("rules", []) if isinstance(r, list) and len(r) == 6
                     and r[:3] == [host, destination, action] and r[3:5] == [0, priority]
                     and type(r[5]) is int and r[5] >= 0), None)
        checked = bool(rule) and flow_at >= at-12
        out["rule"] = {"state": "verified" if checked else "unconfirmed", "action": action,
                       "at": min(at, flow_at) if checked else at,
                       "packets": rule[5] if checked else None,
                       "left": max(0, measure[3]-max(0, now-at))}
    elif defense is not None:
        out["rule"] = {"state": "none", "action": None, "at": at}
    at, events = fresh("events")
    if start and events is not None and at >= start:
        finish = min(now, end+4 if end else now)
        out["events"] = [{"at": r[0], "kind": r[1], "verified": r[4],
                          "same_second": r[0] == int(start)} for r in events
                         if isinstance(r, list) and len(r) == 6 and r[2:4] == [host, destination]
                         and finite(r[0]) and int(start) <= r[0] <= finish][:12]
        out["events_at"] = at
    at, alerts = fresh("alerts")
    if start and alerts is not None and at >= start:
        out["ids"] = sum(1 for r in alerts if isinstance(r, list) and len(r) == 4
                         and r[1:3] == [host, destination] and finite(r[0])
                         and int(start) <= r[0] <= min(now, end+4 if end else now))
    return out
