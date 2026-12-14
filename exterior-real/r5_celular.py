"""Ensayo R5 por HTTP, con origen exterior .70 y solicitudes reales del teléfono."""
import argparse
from datetime import datetime, timezone
import ipaddress
import inspect
import json
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse

SOURCE = '203.0.113.70'
PREFIX = 'g2-r5-phone-'
PUBLIC_PORT, LOCAL_PORT, GATEWAY_PORT = 9080, 46514, 65104
SSH = ['ssh.exe','-T','-o','BatchMode=yes','-o','ConnectTimeout=6','-o','StrictHostKeyChecking=yes']
PAGE = '''<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Prueba R5</title><style>body{font:18px system-ui;max-width:650px;margin:40px auto;padding:20px}button,a{display:block;padding:18px;margin:18px 0}button{font:inherit}</style>
<h1>Prueba controlada de R5</h1><p>Comprueba primero el tráfico normal. El botón de prueba enviará un marcador inocuo y se espera que bloquee el acceso de este teléfono al laboratorio durante 60 segundos.</p>
<p>No introduzcas usuarios ni contraseñas en esta página HTTP.</p>
<button onclick="probe('/g2-normal')">1. Comprobar conexión normal</button>
<button onclick="probe('/g2-r5-phone')">2. Ejecutar prueba de detección</button>
<pre id="result" style="white-space:pre-wrap" aria-live="polite"></pre>
<p>Después comprueba que Portal/LMS dejan de responder y recuperan el acceso cuando vence el bloqueo. Esta página local puede seguir abriendo durante el bloqueo.</p>
<script>async function probe(path){const buttons=document.querySelectorAll('button');buttons.forEach(b=>b.disabled=true);const out=document.getElementById('result');out.textContent='Esperando respuesta del laboratorio…';const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),10000);try{const r=await fetch(path,{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',signal:controller.signal});await r.text();out.textContent=new Date().toLocaleTimeString()+' · '+path+' · HTTP '+r.status;}catch(e){out.textContent=new Date().toLocaleTimeString()+' · Sin respuesta del laboratorio. Comprueba el estado de R5 en la laptop.';}finally{clearTimeout(timer);buttons.forEach(b=>b.disabled=false);}}</script></html>'''.encode()


def log(message):print(datetime.now().astimezone().isoformat(timespec='seconds')+' '+message,flush=True)


def remote(code):
    result = subprocess.run(SSH+['-J','ubuntu@10.20.12.231','ubuntu@192.168.0.20','python3 -'],
                            input=code,text=True,encoding='utf-8',capture_output=True,timeout=25,
                            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if result.returncode:raise RuntimeError(result.stderr.strip() or 'Falló SSH hacia app.')
    return result.stdout


def test_flow_matches(expected,actual):
    from exterior_core import actual_contains,_number
    timeout=_number(actual.get('hardTimeoutSec',0))
    if not 0<timeout<=int(expected['hard_timeout']):return False
    # The Portal verifier caps its own grants at 30 s. Check this test's real
    # lease separately, then reuse its exact match/action/table verification.
    return actual_contains(dict(expected,hard_timeout='0'),dict(actual,hardTimeoutSec=0))


def route_code(seconds, remove=False):
    return f'''
import json,sys,time,urllib.request
from pathlib import Path
sys.path.insert(0,'/opt/sdn-expo-exterior')
from exterior_core import tcp_rules,actual_contains
{inspect.getsource(test_flow_matches)}
top=json.loads(Path('/etc/sdn-g2/topology.json').read_text())
cfg={{'external_ip':'{SOURCE}','gateway_mac':'fa:16:3e:d2:93:d8'}}
prefix='{PREFIX}'
url='http://127.0.0.1:8080'
def api(path,body=None,method=None):
    req=urllib.request.Request(url+path,data=None if body is None else json.dumps(body).encode(),headers={{'Content-Type':'application/json'}},method=method)
    with urllib.request.urlopen(req,timeout=5) as reply:return json.load(reply)
if {remove!r}:
    entries=api('/wm/staticflowpusher/list/all/json')
    removed=[]
    for collection in entries.values():
        for row in collection:
            for name in row:
                if name.startswith(prefix):api('/wm/staticflowpusher/json',{{'name':name}},'DELETE');removed.append(name)
    print(json.dumps({{'removed':removed}}))
else:
    rules=tcp_rules(top,cfg,'h5',8080,'r5-phone',2600,{seconds})
    for rule in rules:
        rule['name']=prefix+rule['name'].split('g2-expo-native-',1)[1]
        api('/wm/staticflowpusher/json',rule,'POST')
    for attempt in range(12):
        actual=api('/wm/core/switch/all/flow/json')
        if all(any(test_flow_matches(rule,row) for row in actual.get(rule['switch'],{{}}).get('flows',[])) for rule in rules):break
        time.sleep(.25)
    else:raise RuntimeError('No se confirmó el recorrido HTTP del celular.')
    print(json.dumps({{'rules':len(rules),'seconds':{seconds},'source':'{SOURCE}','destination':'192.168.10.101:8080','priority':2600}}))
'''


def summary_code():
    return f'''
import json,urllib.request,urllib.parse
from datetime import datetime,timedelta,timezone
base='http://127.0.0.1:9451/r5/'
for path in ('health','blocks','incidents'):
    query='?since='+urllib.parse.quote((datetime.now(timezone.utc)-timedelta(hours=2)).isoformat()) if path=='incidents' else ''
    with urllib.request.urlopen(base+path+query,timeout=5) as reply:data=json.load(reply)
    if path=='incidents':data=[r for r in data if r.get('external_ip')=='{SOURCE}'][-4:]
    if path=='blocks':data=[r for r in data if r.get('ip')=='{SOURCE}']
    print(path,json.dumps(data,ensure_ascii=False))
'''


def request_target(data):
    try:method,target,version=data.split(b'\r\n',1)[0].decode('ascii').split(' ')
    except (ValueError,UnicodeError):return None
    if method not in ('GET','HEAD') or version not in ('HTTP/1.0','HTTP/1.1'):return None
    if target not in ('/','/g2-normal','/g2-r5-phone','/favicon.ico'):return None
    return target


class Handler(socketserver.BaseRequestHandler):
    def response(self,code,body=b''):
        self.request.sendall(('HTTP/1.1 '+code+'\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: '+str(len(body))+'\r\n\r\n').encode()+body)

    def handle(self):
        server=self.server
        if self.client_address[0]!=server.client_ip:return
        if time.monotonic()>=server.deadline:return
        self.request.settimeout(6)
        try:
            end=time.monotonic()+6
            while True:
                data=self.request.recv(2048,socket.MSG_PEEK)
                if not data:return
                if b'\r\n' in data:break
                if len(data)>=2048 or time.monotonic()>end:return
                time.sleep(.01)
            target=request_target(data)
            if target is None:return self.response('403 Forbidden')
            if target=='/':return self.response('200 OK',PAGE)
            if target=='/favicon.ico':return self.response('204 No Content')
            if not server.slots.acquire(blocking=False):return self.response('503 Service Unavailable')
            try:
                try:upstream=socket.create_connection(('127.0.0.1',LOCAL_PORT),timeout=6)
                except OSError:return self.response('503 Service Unavailable',b'El tunel de prueba se esta conectando. Vuelve a intentarlo.')
                log('Petición '+target+' desde el teléfono '+self.client_address[0])
                with upstream:
                    while time.monotonic()<server.deadline:
                        ready,_,_=select.select([self.request,upstream],[],[],8)
                        if not ready:return
                        for source in ready:
                            chunk=source.recv(65536)
                            if not chunk:return
                            (upstream if source is self.request else self.request).sendall(chunk)
            finally:server.slots.release()
        except OSError as error:log('Conexión de ensayo: '+type(error).__name__)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=False
    daemon_threads=True


def serve(client_ip,seconds):
    command=SSH+['-N','-o','ExitOnForwardFailure=yes','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=2',
        '-L',f'127.0.0.1:{LOCAL_PORT}:192.168.0.1:{GATEWAY_PORT}','ubuntu@10.20.12.231']
    tunnel=None
    with Server(('192.168.137.1',PUBLIC_PORT),Handler) as server:
        server.client_ip=client_ip;server.deadline=time.monotonic()+seconds
        server.slots=threading.BoundedSemaphore(8)
        started=False
        try:
            print(remote(route_code(seconds)))
            threading.Thread(target=server.serve_forever,daemon=True).start();started=True
            log('Prueba HTTP: http://192.168.137.1:9080/ · sólo teléfono '+client_ip)
            while time.monotonic()<server.deadline:
                if tunnel is None or tunnel.poll() is not None:
                    if tunnel is not None:log('SSH de ensayo terminó: '+str(tunnel.returncode))
                    tunnel=subprocess.Popen(command,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
                time.sleep(2)
        except KeyboardInterrupt:log('Ensayo detenido por el operador.')
        finally:
            if started:server.shutdown()
            if tunnel is not None and tunnel.poll() is None:
                tunnel.terminate()
                try:tunnel.wait(timeout=5)
                except subprocess.TimeoutExpired:tunnel.kill();tunnel.wait()
            try:print(remote(route_code(seconds,remove=True)))
            except Exception as error:log('No se pudo confirmar limpieza; los permisos vencen solos: '+str(error))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('preparar','estado','retirar'))
    parser.add_argument('--client-ip')
    parser.add_argument('--seconds',type=int,default=900)
    args=parser.parse_args()
    if not 60<=args.seconds<=1800:parser.error('La ventana de prueba debe estar entre 60 y 1800 segundos.')
    if args.action=='estado':print(remote(summary_code()));return
    if args.action=='retirar':print(remote(route_code(args.seconds,remove=True)));return
    if not args.client_ip:parser.error('Indica --client-ip con la IP del teléfono que ya usa el Portal.')
    client=ipaddress.ip_address(args.client_ip)
    if client not in ipaddress.ip_network('192.168.137.0/24') or client in (ipaddress.ip_address('192.168.137.1'),ipaddress.ip_address('192.168.137.0'),ipaddress.ip_address('192.168.137.255')):
        parser.error('IP del teléfono fuera del hotspot.')
    serve(str(client),args.seconds)


if __name__=='__main__':main()
