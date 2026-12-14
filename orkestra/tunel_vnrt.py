"""Mantiene el túnel local de telemetría de Orkestra. No modifica reglas SDN."""
from datetime import datetime
from pathlib import Path
import argparse
import os
import subprocess
import sys
import tempfile
import time

COMMAND = [
    'ssh.exe', '-T', '-N', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=6',
    '-o', 'StrictHostKeyChecking=yes', '-o', 'ExitOnForwardFailure=yes',
    '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=2',
    '-L', '127.0.0.1:8765:127.0.0.1:8765',
    '-J', 'ubuntu@10.20.12.231', 'ubuntu@192.168.0.20',
]


def log(message):
    print(datetime.now().astimezone().isoformat(timespec='seconds')+' '+message, flush=True)


def supervise():
    delay = 2
    while True:
        tunnel = None
        started = time.monotonic()
        try:
            log('Abriendo túnel de lecturas del VNRT en 127.0.0.1:8765.')
            tunnel = subprocess.Popen(COMMAND, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            status = tunnel.wait()
            log('El túnel de lecturas terminó con código '+str(status)+'.')
        except FileNotFoundError:
            raise SystemExit('No se encuentra ssh.exe. Instala el cliente OpenSSH.')
        except OSError as error:
            log('No se pudo iniciar SSH: '+str(error))
        finally:
            if tunnel is not None and tunnel.poll() is None:
                tunnel.terminate()
                try:
                    tunnel.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    tunnel.kill()
                    tunnel.wait()
        if time.monotonic()-started >= 60:
            delay = 2
        log('Reintentando en '+str(delay)+' segundos.')
        time.sleep(delay)
        delay = min(30, delay*2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--background', action='store_true')
    args = parser.parse_args()
    if args.background:
        target = Path(tempfile.gettempdir())/'orkestra-tunel-vnrt.log'
        with target.open('ab') as output:
            subprocess.Popen([sys.executable, '-B', str(Path(__file__).resolve())],
                             stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        print('Túnel de lecturas en segundo plano. Registro: '+str(target))
        return
    # El bloqueo del sistema se libera incluso si termina el proceso abruptamente.
    # Evita lanzar supervisores duplicados mientras el túnel se está recuperando.
    import msvcrt
    with (Path(tempfile.gettempdir())/'orkestra-tunel-vnrt.lock').open('a+b') as guard:
        if os.fstat(guard.fileno()).st_size == 0:
            guard.write(b'0')
            guard.flush()
        guard.seek(0)
        try:
            msvcrt.locking(guard.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            log('Ya hay un supervisor del túnel de lecturas en ejecución.')
            return
        try:
            supervise()
        except KeyboardInterrupt:
            log('Túnel de lecturas detenido por el operador.')


if __name__ == '__main__':
    main()
