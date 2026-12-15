"""Consultas HTTPS pequeñas a los dos servicios de R4, con destinos y límites fijos."""
import time
import urllib.error
import urllib.request


def bounded_https(opener, target, profile, clock=time.monotonic, sleep=time.sleep):
    # La misma función se incluye en el worker SSH y se prueba sin red.
    targets = {"lms": "https://192.168.10.101/", "notas": "https://192.168.10.102/"}
    counts = {"single": 1, "read": 3}
    if target not in targets or profile not in counts:
        raise ValueError("consulta no disponible")
    started = clock()
    rows = []
    for index in range(counts[profile]):
        if clock() - started >= 12:
            break
        if index:
            sleep(min(2, 12-(clock()-started)))
        if clock() - started >= 12:
            break
        begin, received, code = clock(), 0, 0
        request = urllib.request.Request(targets[target], headers={"User-Agent": "Orkestra-R4/1.0"})
        try:
            try:
                response = opener.open(request, timeout=2)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                code = response.code
                while received < 65536 and clock() - started < 12:
                    block = response.read(min(8192, 65536 - received))
                    if not block:
                        break
                    received += len(block)
        except (OSError, urllib.error.URLError):
            pass
        rows.append({"http_code": code, "bytes": received,
                     "elapsed_ms": round((clock() - begin) * 1000), "limited": received == 65536})
        if code != 200:
            break
    return {"requests": rows, "bytes": sum(r["bytes"] for r in rows),
            "elapsed_ms": round((clock() - started) * 1000),
            "complete": len(rows) == counts[profile] and all(r["http_code"] == 200 for r in rows)}


def probe_result(value, profile):
    """No devuelve páginas, cookies ni campos arbitrarios del transporte remoto."""
    limit = {"single": 1, "read": 3}[profile]
    rows = value.get("requests")
    if not isinstance(rows, list) or not 1 <= len(rows) <= limit:
        raise ValueError("resultado no confirmado")
    clean = []
    for row in rows:
        code, size, elapsed = (row[k] for k in ("http_code", "bytes", "elapsed_ms"))
        if (any(type(v) is not int for v in (code, size, elapsed)) or
                code != 0 and not 100 <= code <= 599 or not 0 <= size <= 65536 or
                not 0 <= elapsed <= 40000):
            raise ValueError("resultado inválido")
        clean.append({"http_code": code, "bytes": size, "elapsed_ms": elapsed,
                      "limited": size == 65536})
    elapsed = value.get("elapsed_ms")
    if type(elapsed) is not int or not 0 <= elapsed <= 40000:
        raise ValueError("duración inválida")
    return {"requests": clean, "bytes": sum(row["bytes"] for row in clean),
            "elapsed_ms": elapsed,
            "complete": len(clean) == limit and all(row["http_code"] == 200 for row in clean)}
