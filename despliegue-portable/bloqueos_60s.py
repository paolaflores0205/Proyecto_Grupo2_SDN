"""Ajuste de la VM app. Sin --aplicar solo comprueba el plan y los servicios."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time

R3 = Path("/etc/sdn-p03/receiver.json")
R4 = Path("/etc/sdn-r4/config.json")
R5 = Path("/etc/sdn-r5/policy.json")
PILOT = Path("/opt/sdn-p03/r3.py")
SERVICES = {
    PILOT: "sdn-p03-events",
    R3: "sdn-p03-events",
    R4: "sdn-r4",
    R5: "sdn-r5",
}
SECONDS = 60
SYSTEMCTL = "/usr/bin/systemctl"


def update(path, original):
    if path == PILOT:
        # El adaptador antiguo rechaza los 60 s antes de iniciar el receptor.
        if b"p['duration_seconds'] not in (30, 60)" in original:
            return original
        if hashlib.sha256(original).hexdigest() != "8888e353a1c53027f765b50820c7b2dc2643f53d05a16f6b797d623b4788e092":
            raise ValueError("El adaptador de ensayos difiere de la versión comprobada.")
        lines = original.splitlines(keepends=True)
        pos = next(i for i, line in enumerate(lines) if b"p['duration_seconds'] != 30" in line)
        lines[pos] = lines[pos].replace(b"!= 30", b"not in (30, 60)")
        lines[pos+1] = ("        raise Rejected('AVZ12 admite 30 s (original) o 60 s (expo) "
                        "y una edad máxima de 120 s')\n").encode()
        body = b"".join(lines)
        compile(body, str(path), "exec")
        return body
    data = json.loads(original)
    if path == R3:
        data["r3"]["durations_s"] = [SECONDS]
        for case in data.get("policies", {}).values():
            case["duration_seconds"] = SECONDS
    elif path == R4:
        data.update(base_timeout_s=SECONDS, escalated_timeout_s=SECONDS)
    elif path == R5:
        data["durations"].update(base_seconds=SECONDS, max_seconds=SECONDS,
                                 escalation_factor=1, feed_seconds=SECONDS)
    else:
        raise ValueError("Ruta no admitida")
    if data == json.loads(original):
        return original
    return (json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def write_atomic(path, data):
    attrs = path.lstat()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.flush()
            os.fchown(tmp.fileno(), attrs.st_uid, attrs.st_gid)
            os.fchmod(tmp.fileno(), stat.S_IMODE(attrs.st_mode))
            os.fsync(tmp.fileno())
            os.replace(name, path)
        finally:
            name.unlink(missing_ok=True)


def active_pid(service):
    result = subprocess.check_output(
        [SYSTEMCTL, "show", service, "-p", "ActiveState,SubState,MainPID"], text=True, timeout=10)
    info = dict(line.split("=", 1) for line in result.splitlines())
    if info["ActiveState"] != "active" or info["SubState"] != "running" or int(info["MainPID"]) == 0:
        raise RuntimeError(f"{service} no está activo")
    return info["MainPID"]


def restart(service):
    subprocess.run([SYSTEMCTL, "restart", service], check=True, timeout=45)
    pid = active_pid(service)
    time.sleep(3)
    if active_pid(service) != pid:
        raise RuntimeError(f"{service} no se estabilizó")
    print(f"{service} activo (PID {pid})", flush=True)


def main(apply=False):
    if apply and os.geteuid() != 0:
        raise PermissionError("Se necesita sudo en la VM app.")
    before, changes = {}, {}
    for path, service in SERVICES.items():
        attrs = path.lstat()
        if not stat.S_ISREG(attrs.st_mode) or attrs.st_uid != 0 or path.resolve() != path:
            raise ValueError(f"Archivo inesperado en {path}")
        before[path] = path.read_bytes()
        target = update(path, before[path])
        if target != before[path]:
            changes[path] = target
        print(service, path, "pendiente" if path in changes else "correcto")
    for service in dict.fromkeys(SERVICES.values()):
        active_pid(service)
    if not changes or not apply:
        return
    backup = Path(tempfile.mkdtemp(prefix="sdn-bloqueos-", dir="/var/backups"))
    for path in changes:
        (backup / path.name).write_bytes(before[path])
    print("Respaldo privado:", backup, flush=True)
    written, restarted = [], []
    try:
        for path, body in changes.items():
            if path.read_bytes() != before[path]:
                raise RuntimeError(f"{path} cambió durante la actualización")
            write_atomic(path, body)
            written.append(path)
        for service in dict.fromkeys(SERVICES[path] for path in changes):
            restarted.append(service)
            restart(service)
        for path in changes:
            if path.read_bytes() != changes[path]:
                raise RuntimeError(f"No se verificó {path}")
        for service in restarted:
            active_pid(service)
    except BaseException:
        print("No se completó el cambio. Restaurando el respaldo.", flush=True)
        for path in reversed(written):
            write_atomic(path, before[path])
        for service in restarted:
            try:
                restart(service)
            except Exception:
                print("Revisar el servicio", service, flush=True)
        raise
    print("Listo. Bloqueos nuevos de R3, R4 y R5 de 60 segundos.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aplicar", action="store_true")
    main(parser.parse_args().aplicar)
