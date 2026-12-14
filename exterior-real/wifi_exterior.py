"""Transparent TCP/TLS transport: hotspot -> gw -> sw5. No H1/H2/H3."""
import argparse
import os
import tempfile
from collections import deque
from datetime import datetime
import ipaddress
import json
from pathlib import Path
import select
import shlex
import socket
import socketserver
import subprocess
import threading
import time

PUBLIC={'portal':8443,'lms':9447,'notas':9445,'administracion':9446}
LOCAL={key:46510+i for i,key in enumerate(PUBLIC)}
GW_PORTS={key:65100+i for i,key in enumerate(PUBLIC)}
VERSION='2026.12.13.3'


def ssh_detail(result):
    detail=getattr(result,'stderr',None) or b''
    if isinstance(detail,bytes):detail=detail.decode('utf-8',errors='replace')
    detail=detail.strip()[-2500:]
    if not detail:return 'SSH terminó con código '+str(result.returncode)+'.'
    lower=detail.lower()
    if 'permission denied' in lower:
        hint='Falta autenticación SSH por clave autorizada para gateway o app.'
    elif 'host key verification failed' in lower:
        hint='Falta verificar la clave del servidor SSH en esta laptop; comprueba su huella antes de aceptarla.'
    elif 'timed out' in lower or 'no route to host' in lower:
        hint='No se alcanza el servidor SSH; comprueba la conexión de esta laptop al VNRT.'
    else:hint='Falló la conexión SSH o la comprobación remota.'
    return hint+'\n'+detail


def diagnose():
    """Read-only checks: no listeners, no session reset, no SDN changes."""
    base=['ssh.exe','-T','-o','BatchMode=yes','-o','ConnectTimeout=6','-o','StrictHostKeyChecking=yes']
    probe="import socket,subprocess; r=subprocess.run(['systemctl','is-active','sdn-expo-exterior'],capture_output=True,text=True); print('sdn-expo-exterior: '+r.stdout.strip()); s=socket.create_connection(('127.0.0.1',9462),timeout=5); s.close(); raise SystemExit(r.returncode)"
    checks=[('Gateway del VNRT',base+['ubuntu@10.20.12.231','hostname']),
            ('APP a través del gateway',base+['-J','ubuntu@10.20.12.231','ubuntu@192.168.0.20','python3 -c '+shlex.quote(probe)])]
    print('Diagnóstico de transporte '+VERSION+' · sólo lectura',flush=True)
    for label,command in checks:
        print('Comprobando '+label+'...',flush=True)
        try:result=subprocess.run(command,capture_output=True,timeout=20,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        except (OSError,subprocess.TimeoutExpired) as error:
            print(type(error).__name__+': '+str(error),flush=True);return 1
        if result.returncode:
            print(ssh_detail(result),flush=True);return 1
        output=result.stdout or b''
        if isinstance(output,bytes):output=output.decode('utf-8',errors='replace')
        print(output.strip(),flush=True)
    print('Gateway, APP y el servicio exterior responden. Este diagnóstico no cerró sesiones.',flush=True)
    return 0


class Traffic:
    """One native phone. Count forwarded TLS bytes, never payloads."""
    def __init__(self):
        self.lock=threading.Lock()
        self.totals=[0,0]
        self.previous=None
        self.rows=deque(maxlen=60)

    def add(self,upload,size):
        with self.lock:
            self.totals[0 if upload else 1]+=size

    def sample(self,ready):
        with self.lock:
            now=time.monotonic()
            counts=self.totals.copy()
        if not ready:
            self.rows.clear()
            self.previous=None
            return []
        if self.previous:
            start,old=self.previous
            if 0<now-start<3:
                self.rows.append([time.time(),*((a-b)/(now-start) for a,b in zip(counts,old))])
            else:self.rows.clear()
        self.previous=(now,counts)
        return list(self.rows)

    def publish(self,ready):
        path=Path(tempfile.gettempdir())/'sdn-stand'/'trafico-tls.json'
        while True:
            rows=self.sample(ready.is_set())
            try:
                path.parent.mkdir(exist_ok=True)
                with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as f:
                    json.dump(rows,f)
                try:os.replace(f.name,path)
                finally:Path(f.name).unlink(missing_ok=True)
            except OSError:pass
            time.sleep(1)


traffic=Traffic()


class Visitors:
    def __init__(self,operator_ip='192.168.137.1',client_ip=None):
        self.ip=None;self.last=0;self.active=0;self.lock=threading.Lock()
        self.operator_ip=operator_ip;self.client_ip=client_ip
    def acquire(self,ip):
        with self.lock:
            if ip==self.operator_ip or (self.client_ip and ip!=self.client_ip):return False
            now=time.monotonic()
            if self.ip and self.ip!=ip and (self.active or now-self.last<900):return False
            if self.active>=32:return False
            self.ip=ip;self.last=now;self.active+=1;return True
    def release(self):
        with self.lock:self.last=time.monotonic();self.active-=1


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server=self.server
        if ipaddress.ip_address(self.client_address[0]) not in server.network:return
        # A bare IP can make a browser try HTTP first. Redirect that request
        # before reserving a client; encrypted TLS bytes are never consumed.
        try:
            self.request.settimeout(8)
            beginning=self.request.recv(8,socket.MSG_PEEK)
            self.request.settimeout(None)
            if beginning.startswith((b'GET ',b'HEAD ')):
                address,port=server.server_address
                response=f'HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{address}:{port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
                self.request.sendall(response.encode('ascii'))
                print('HTTP redirigido a HTTPS para '+self.client_address[0],flush=True)
                return
            if not beginning:return
        except OSError:return
        if not server.transport_ready.is_set():
            log('Entrada temporalmente sin servicio: reconectando al VNRT.')
            return
        if not server.visitors.acquire(self.client_address[0]):
            print('Conexión rechazada para '+self.client_address[0]+': entrada reservada al teléfono del ensayo.',flush=True)
            return
        print('Conexión del teléfono '+self.client_address[0]+' al puerto '+str(server.server_address[1]),flush=True)
        try:
            with socket.create_connection(('127.0.0.1',server.local_port),timeout=6) as remote:
                sockets=[self.request,remote]
                while True:
                    if not server.transport_ready.is_set():return
                    ready,_,_=select.select(sockets,[],[],60)
                    if not ready:return
                    for source in ready:
                        if not server.transport_ready.is_set():return
                        data=source.recv(65536)
                        if not data:return
                        (remote if source is self.request else self.request).sendall(data)
                        traffic.add(source is self.request,len(data))
        except (OSError,TimeoutError) as error:
            print('Transporte: '+type(error).__name__+' '+str(error),flush=True)
        finally:server.visitors.release()


class Server(socketserver.ThreadingTCPServer):
    daemon_threads=True
    allow_reuse_address=False


def log(message):
    print(datetime.now().astimezone().isoformat(timespec='seconds')+' '+message,flush=True)


def supervise_tunnel(command,reset_command,transport_ready):
    """Reconnect the SSH transport; authorize no client before a successful reset."""
    delay=2
    while True:
        tunnel=None;online_since=None
        transport_ready.clear()
        try:
            log('Conectando el túnel SSH al VNRT.')
            tunnel=subprocess.Popen(command,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            result=subprocess.run(reset_command,capture_output=True,timeout=20,
                                  creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            if result.returncode:
                raise ConnectionError('No se pudo cerrar la sesión exterior anterior. '+ssh_detail(result))
            status=tunnel.poll()
            if status is not None:
                raise ConnectionError('El túnel SSH terminó durante el inicio con código '+str(status)+'.')
            online_since=time.monotonic()
            transport_ready.set()
            log('Túnel disponible. La sesión exterior anterior fue cerrada; inicia sesión en el Portal.')
            status=tunnel.wait()
            log('El túnel SSH terminó con código '+str(status)+'.')
        except FileNotFoundError:
            raise SystemExit('No se encuentra ssh.exe. Instala el cliente OpenSSH y comprueba su PATH.')
        except (OSError,subprocess.TimeoutExpired) as error:
            log('Fallo al conectar: '+type(error).__name__+' '+str(error))
        finally:
            transport_ready.clear()
            if tunnel is not None and tunnel.poll() is None:
                tunnel.terminate()
                try:tunnel.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    tunnel.kill();tunnel.wait()
        if online_since is not None and time.monotonic()-online_since>=60:delay=2
        log('Reintentando en '+str(delay)+' segundos. Ctrl+C detiene el programa.')
        time.sleep(delay)
        delay=min(delay*2,30)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hotspot',default='192.168.137.1')
    parser.add_argument('--client-ip',help='Reservar este ensayo para una IP concreta del hotspot')
    parser.add_argument('--diagnostico',action='store_true',help='Comprobar SSH y el servicio, sin cerrar sesiones ni abrir puertos')
    parser.add_argument('--version',action='version',version=VERSION)
    args=parser.parse_args()
    if args.diagnostico:raise SystemExit(diagnose())
    interface=ipaddress.IPv4Interface(args.hotspot+'/24')
    if interface.ip!=interface.network[1] or not interface.ip.is_private:raise SystemExit('Usa la dirección de la interfaz del hotspot.')
    if args.client_ip:
        client=ipaddress.IPv4Address(args.client_ip)
        if client not in interface.network or client in (interface.ip,interface.network.network_address,interface.network.broadcast_address):
            raise SystemExit('La IP del teléfono debe pertenecer al hotspot.')
    command=['ssh.exe','-T','-N','-o','BatchMode=yes','-o','ConnectTimeout=6','-o','StrictHostKeyChecking=yes',
             '-o','ExitOnForwardFailure=yes','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=2']
    for key in PUBLIC:command+=['-L',f'127.0.0.1:{LOCAL[key]}:192.168.0.1:{GW_PORTS[key]}']
    command+=['ubuntu@10.20.12.231']
    servers=[];visitors=Visitors(operator_ip=args.hotspot,client_ip=args.client_ip)
    transport_ready=threading.Event()
    try:
        for key,port in PUBLIC.items():
            server=Server((args.hotspot,port),Handler)
            server.local_port=LOCAL[key];server.network=interface.network;server.visitors=visitors
            server.transport_ready=transport_ready
            servers.append(server)
        reset="import json,urllib.request;opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));r=opener.open(urllib.request.Request('http://127.0.0.1:9462/reset',data=b'{}'),timeout=12);assert json.load(r).get('reset') is True"
        reset_command=['ssh.exe','-T','-o','BatchMode=yes','-o','ConnectTimeout=6','-o','StrictHostKeyChecking=yes',
                       '-J','ubuntu@10.20.12.231','ubuntu@192.168.0.20','python3 -c '+shlex.quote(reset)]
        threading.Thread(target=traffic.publish,args=(transport_ready,),daemon=True).start()
        for server in servers:
            server.running=True;threading.Thread(target=server.serve_forever,daemon=True).start()
        print('Portal nativo: https://'+args.hotspot+':8443/',flush=True)
        print('Primer ensayo: un solo teléfono. TLS se transporta sin modificarlo.',flush=True)
        print('Cerrar esta ventana detiene las entradas del hotspot.',flush=True)
        supervise_tunnel(command,reset_command,transport_ready)
    except KeyboardInterrupt:log('Transporte detenido por el operador.')
    finally:
        transport_ready.clear()
        for server in servers:
            if getattr(server,'running',False):server.shutdown()
            server.server_close()


if __name__=='__main__':main()
