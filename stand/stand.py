"""Arranque y supervisión de Orkestra y del acceso exterior durante la exposición."""
from datetime import datetime
from pathlib import Path
import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

from windows_session import ProcessGroup, keep_awake

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = Path(tempfile.gettempdir())/'sdn-stand'
STATE = RUNTIME/'estado.json'
STOP = RUNTIME/'detener'
PANEL_PORT = 58605


def log(message):
    print(datetime.now().astimezone().isoformat(timespec='seconds')+' '+message, flush=True)


def jobs():
    return {
        'lecturas': [sys.executable, '-B', str(ROOT/'orkestra'/'tunel_vnrt.py')],
        'celular': [sys.executable, '-B', str(ROOT/'exterior-real'/'wifi_exterior.py')],
        'panel': [sys.executable, '-B', str(ROOT/'orkestra'/'orkestra_lab_runner.py'), '--port', str(PANEL_PORT)],
    }


class Child:
    def __init__(self, name, command):
        self.name, self.command = name, command
        self.process = self.group = None
        self.next_start = self.started = 0
        self.delay = 2

    def tick(self, now):
        if self.process is not None:
            status = self.process.poll()
            if status is None:
                return
            log(self.name+' terminó con código '+str(status)+'.')
            self.close()
            if now-self.started >= 60:
                self.delay = 2
            self.next_start = now+self.delay
            self.delay = min(30, self.delay*2)
        if now < self.next_start:
            return
        try:
            self.group = ProcessGroup()
            with (RUNTIME/(self.name+'.log')).open('ab') as output:
                self.process = subprocess.Popen(self.command, stdout=output, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL, cwd=str(Path(self.command[2]).parent),
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            self.group.attach(self.process.pid)
            self.started = now
            log(self.name+' iniciado; PID '+str(self.process.pid)+'.')
        except OSError as error:
            log('No se pudo iniciar '+self.name+': '+str(error))
            self.close()
            self.next_start = now+self.delay
            self.delay = min(30, self.delay*2)

    def close(self):
        if self.group is not None:
            self.group.close()  # Also closes any SSH descendants left by a crashed Python process.
            self.group = None
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process = None


def write_state(children, running, awake):
    payload = {'running': running, 'at': time.time(), 'pid': os.getpid(), 'keep_awake': awake,
               'panel': 'http://127.0.0.1:'+str(PANEL_PORT)+'/',
               'children': {c.name: c.process.pid if c.process is not None else None for c in children}}
    temporary = STATE.with_suffix('.tmp')
    temporary.write_text(json.dumps(payload), encoding='utf-8')
    temporary.replace(STATE)


def run():
    import msvcrt
    RUNTIME.mkdir(exist_ok=True)
    with (RUNTIME/'sesion.lock').open('a+b') as guard:
        if os.fstat(guard.fileno()).st_size == 0:
            guard.write(b'0'); guard.flush()
        guard.seek(0)
        try:
            msvcrt.locking(guard.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            log('La sesión del stand ya está en ejecución.')
            return
        # Do not adopt or terminate unrelated programs using these ports.
        ports = [('127.0.0.1', 8765), ('127.0.0.1', PANEL_PORT)]
        ports += [('192.168.137.1', p) for p in (8443, 9445, 9446, 9447)]
        ports += [('127.0.0.1', p) for p in range(46510, 46514)]
        for address, port in ports:
            with socket.socket() as probe:
                probe.settimeout(.3)
                if probe.connect_ex((address, port)) == 0:
                    raise SystemExit('El puerto '+str(port)+' está ocupado por otra sesión. Detén esa sesión antes de iniciar el stand.')
        STOP.unlink(missing_ok=True)
        children = [Child(name, command) for name, command in jobs().items()]
        awake = False
        try:
            keep_awake(True); awake = True
            log('Sesión del stand iniciada; suspensión por inactividad inhibida temporalmente.')
            while not STOP.exists():
                now = time.monotonic()
                for child in children:
                    child.tick(now)
                write_state(children, True, awake)
                time.sleep(1)
        except KeyboardInterrupt:
            log('Sesión detenida por el operador.')
        finally:
            for child in reversed(children):
                child.close()
            if awake:
                keep_awake(False)
            write_state(children, False, False)
            STOP.unlink(missing_ok=True)
            log('Sesión finalizada; solicitud de energía liberada.')


def status():
    try:
        data = json.loads(STATE.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        print('La sesión del stand no está iniciada.')
        return False
    active = data.get('running') and 0 <= time.time()-data.get('at', 0) < 10
    print('Supervisor: '+('ACTIVO' if active else 'DETENIDO'))
    print('Panel: '+data.get('panel', ''))
    print('Portal del celular: https://192.168.137.1:8443/')
    print('Registros: '+str(RUNTIME))
    if active:
        for name, pid in data.get('children', {}).items():
            print(name+': '+('proceso '+str(pid) if pid else 'esperando reinicio'))
        local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with local.open('http://127.0.0.1:'+str(PANEL_PORT)+'/api/map', timeout=4) as response:
                ports = json.load(response).get('ports', {})
                valid = 0 <= time.time()-ports.get('at', 0) < 20 and any(
                    isinstance(v, list) and len(v) >= 2 and all(isinstance(x, (int, float)) and x >= 0 for x in v[:2])
                    for v in ports.get('values', {}).values())
                print('Lecturas VNRT: '+('RECIENTES' if valid else 'esperando muestras'))
        except (OSError, ValueError):
            print('Lecturas VNRT: reconectando o sin acceso al laboratorio')
    return bool(active)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('start', 'run', 'status', 'stop'):
        action.add_argument('--'+name, action='store_true')
    args = parser.parse_args()
    if args.run:
        run()
    elif args.status:
        status()
    elif args.stop:
        RUNTIME.mkdir(exist_ok=True)
        STOP.write_text('stop', encoding='ascii')
        print('Cierre solicitado. El supervisor cerrará sus programas y túneles.')
    else:
        RUNTIME.mkdir(exist_ok=True)
        with (RUNTIME/'supervisor.log').open('ab') as output:
            started = subprocess.Popen([sys.executable, '-B', str(Path(__file__).resolve()), '--run'],
                stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        print('Iniciando la sesión. Activa el hotspot y mantén conexión al VNRT.')
        deadline = time.monotonic()+12
        while time.monotonic() < deadline:
            try:
                data = json.loads(STATE.read_text(encoding='utf-8'))
                if data.get('running') and 0 <= time.time()-data.get('at',0) < 5 and all(data.get('children',{}).values()):
                    local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with local.open('http://127.0.0.1:'+str(PANEL_PORT)+'/',timeout=1) as response:
                        if response.status == 200:break
            except (OSError,ValueError):pass
            if started.poll() is not None and started.returncode != 0:
                raise SystemExit('No se pudo iniciar. Revisa '+str(RUNTIME/'supervisor.log'))
            time.sleep(.5)
        print('Panel: http://127.0.0.1:'+str(PANEL_PORT)+'/')
        print('Usa Estado-Stand.cmd para comprobar las lecturas y Detener-Stand.cmd al terminar.')


if __name__ == '__main__':
    main()
