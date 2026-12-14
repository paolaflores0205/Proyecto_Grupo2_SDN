"""Remove only this demo's services, route, portal overlay and owned flows."""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import sys


def command(args,check=True):return subprocess.run(args,check=check,capture_output=True,text=True)


def unit_remove(name,marker):
    path=Path('/etc/systemd/system')/name
    if not path.exists():return
    if marker not in path.read_text():raise RuntimeError('Unit is not owned by this demo: '+name)
    command(['systemctl','disable','--now',name]);path.unlink()


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('node',choices=('gw','app','h4','h5'))
    parser.add_argument('--apply',action='store_true');args=parser.parse_args()
    if not args.apply:print('PREVIEW: remove this demo from '+args.node);return
    if os.geteuid()!=0 or socket.gethostname().split('.')[0]!=args.node:raise SystemExit('Run with sudo on the named node.')
    if args.node=='gw':unit_remove('sdn-expo-gateway.service','Native Wi-Fi demo NAT')
    else:
        if args.node=='app':
            unit_remove('sdn-expo-exterior.service','Verified exterior-demo permissions')
            env=dict(os.environ,PYTHONPATH='/opt/sdn-expo-exterior:/opt/sdn-portal-paso4')
            cleanup=subprocess.run(['/usr/bin/python3','/opt/sdn-expo-exterior/exterior_core.py','remove'],env=env,capture_output=True,text=True)
            if cleanup.returncode:print('No se confirmó el retiro de reglas; sus permisos de sesión vencen en un máximo de 30 segundos.')
            path=Path('/etc/systemd/system/sdn-portal.service.d/zzzz-expo-exterior.conf')
            if path.exists():
                if 'portal_exterior:app' not in path.read_text():raise RuntimeError('Portal override is not owned by this demo')
                path.unlink()
            command(['systemctl','daemon-reload']);command(['systemctl','restart','sdn-portal.service'])
        unit_remove('sdn-expo-return.service','External Wi-Fi demo return route')
    command(['systemctl','daemon-reload'])
    print('Demo disabled; audit table, source files and backups are retained.')


if __name__=='__main__':main()
