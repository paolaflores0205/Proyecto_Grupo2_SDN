"""Reviewed node-specific installer. Preview by default; --apply needs root."""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys

ROOT=Path(__file__).resolve().parent
DEST=Path('/opt/sdn-expo-exterior')
CONFIG=Path('/etc/sdn-expo-exterior/config.json')
ROUTE_UNIT=Path('/etc/systemd/system/sdn-expo-return.service')
EXTERNAL='203.0.113.70'
PUBLIC={'portal':8443,'lms':9447,'notas':9445,'administracion':9446}


def run(args,**kwargs):return subprocess.run(args,check=True,capture_output=True,text=True,**kwargs)


def gateway_rules(uid=1000):
    targets=[('192.168.10.10',443),('192.168.10.101',443),('192.168.10.102',443),('192.168.10.102',8443)]
    rules=['table ip g2_expo_native {',' chain output { type nat hook output priority dstnat; policy accept;']
    for offset,(address,port) in enumerate(targets):
        rules.append(f'  ip daddr 192.168.0.1 meta skuid {{ 0, {uid} }} tcp dport {65100+offset} ct mark set 0x47525770 dnat to {address}:{port}')
    rules+=[' }',' chain postrouting { type nat hook postrouting priority srcnat; policy accept;',
            '  oifname "ens4" ct mark 0x47525770 snat to '+EXTERNAL,' }','}']
    return '\n'.join(rules)+'\n'


def route_unit(interface):
    if interface not in ('ens4','ens5'):raise ValueError('Unexpected data interface')
    return f'''[Unit]
Description=External Wi-Fi demo return route
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/ip route add {EXTERNAL}/32 via 192.168.10.254 dev {interface}
ExecStop=/usr/sbin/ip route del {EXTERNAL}/32 via 192.168.10.254 dev {interface}
[Install]
WantedBy=multi-user.target
'''


class Install:
    def __init__(self):
        self.backup=Path('/var/backups/sdn-expo-exterior')/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        self.backup.mkdir(parents=True,mode=0o700,exist_ok=False)
        self.manifest=[]

    def write(self,path,content,mode=0o644):
        path=Path(path)
        if path.exists():
            relative=path.relative_to('/')
            target=self.backup/relative;target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(path,target)
        self.manifest.append({'path':str(path),'existed':path.exists()})
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(content,encoding='utf-8',newline='\n');path.chmod(mode)
        (self.backup/'manifest.json').write_text(json.dumps(self.manifest,indent=2))

    def copy_code(self):
        for name in ('exterior_core.py','portal_exterior.py','panel_exterior.html','install_exterior.py','uninstall_exterior.py'):
            self.write(DEST/name,(ROOT/name).read_text(encoding='utf-8'))


def check_route(interface):
    existing=run(['ip','-j','route','show','exact',EXTERNAL+'/32']).stdout
    entries=json.loads(existing)
    if entries and not all(e.get('gateway')=='192.168.10.254' and e.get('dev')==interface for e in entries):
        raise RuntimeError('A different exact route already owns the external identity')
    if entries and not ROUTE_UNIT.exists():raise RuntimeError('An existing route is not owned by this installer')


def gateway_start():
    data=Path('/etc/sdn-expo-exterior/gateway.nft').read_text()
    exists=subprocess.run(['/usr/sbin/nft','list','table','ip','g2_expo_native'],capture_output=True).returncode==0
    batch=('delete table ip g2_expo_native\n' if exists else '')+data
    run(['/usr/sbin/nft','-c','-f','-'],input=batch)
    run(['/usr/sbin/nft','-f','-'],input=batch)


def configure_gateway(install):
    # The translated identity must not belong to any existing host/namespace.
    addresses=json.loads(run(['ip','-j','address']).stdout)
    for line in run(['ip','netns','list']).stdout.splitlines():
        name=line.split()[0]
        addresses+=json.loads(run(['ip','netns','exec',name,'ip','-j','address']).stdout)
    if any(a.get('local')==EXTERNAL for interface in addresses for a in interface.get('addr_info',[])):
        raise RuntimeError('The proposed exterior address already belongs to an interface')
    if Path('/etc/sdn-expo-exterior/gateway.nft').exists():
        if 'g2_expo_native' not in Path('/etc/sdn-expo-exterior/gateway.nft').read_text():raise RuntimeError('Unrecognized gateway file')
    install.copy_code()
    install.write('/etc/sdn-expo-exterior/gateway.nft',gateway_rules(int(run(['id','-u','ubuntu']).stdout)))
    # Keep a snapshot for review, never load or flush the complete ruleset.
    snapshot=install.backup/'gateway-before.nft'
    snapshot.write_text(run(['/usr/sbin/nft','list','ruleset']).stdout);snapshot.chmod(0o600)
    unit='''[Unit]
Description=Native Wi-Fi demo NAT for the SDN perimeter
After=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 /opt/sdn-expo-exterior/install_exterior.py gateway-start --apply
ExecStop=/usr/sbin/nft delete table ip g2_expo_native
[Install]
WantedBy=multi-user.target
'''
    install.write('/etc/systemd/system/sdn-expo-gateway.service',unit)
    run(['systemctl','daemon-reload']);run(['systemctl','enable','sdn-expo-gateway.service'])
    run(['systemctl','restart','sdn-expo-gateway.service'])


def configure_return(install,interface):
    check_route(interface)
    install.write(ROUTE_UNIT,route_unit(interface))
    run(['systemctl','daemon-reload']);run(['systemctl','enable','sdn-expo-return.service'])
    run(['systemctl','restart','sdn-expo-return.service'])


def configure_app(install,mac):
    if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',mac):raise ValueError('Invalid observed gateway MAC')
    topology=json.loads(Path('/etc/sdn-g2/topology.json').read_text())
    if topology['nodes']['app']['switch']!='sw5' or topology['nodes']['app']['port']!=4:
        raise RuntimeError('Portal attachment differs from reviewed sw5/4 inventory')
    check_route(topology['nodes']['app']['data_interface'])
    cfg={'external_ip':EXTERNAL,'gateway_mac':mac,'gateway_data_ip':'192.168.10.254',
         'gateway_switch':'sw5','gateway_port':3,'hotspot_ip':'192.168.137.1','public_ports':PUBLIC}
    portal_cfg=json.loads(Path('/etc/sdn-portal-paso4/config.json').read_text())
    user=portal_cfg['db_user']
    if not re.fullmatch('[A-Za-z0-9_]+',user):raise ValueError('Unexpected database user name')
    sql='''CREATE TABLE IF NOT EXISTS sdn_g2.expo_external_sessions (
      token_hash CHAR(64) PRIMARY KEY,user_id BIGINT NOT NULL,role_id BIGINT NOT NULL,
      terminal_ip VARCHAR(45) NOT NULL,created_at DATETIME(6) NOT NULL,expires_at DATETIME(6) NOT NULL,
      revoked_at DATETIME(6) NULL,state VARCHAR(16) NOT NULL,resources_json TEXT NULL,
      INDEX expiry(expires_at),INDEX terminal(terminal_ip));
    '''+f"GRANT SELECT,INSERT,UPDATE ON sdn_g2.expo_external_sessions TO '{user}'@'127.0.0.1';\n"
    run(['mysql','--protocol=socket'],input=sql)
    install.copy_code();install.write(CONFIG,json.dumps(cfg,indent=2)+'\n',0o640)
    shutil.chown(CONFIG,user='root',group='sdnportal')
    environment=dict(os.environ,PYTHONPATH=str(DEST)+':/opt/sdn-portal-paso4')
    run(['/usr/bin/python3','-B','-c','import portal_exterior; assert portal_exterior.app is not None'],env=environment)
    configure_return(install,topology['nodes']['app']['data_interface'])
    daemon='''[Unit]
Description=Verified exterior-demo permissions through sw5
After=network-online.target mysql.service sdn-rest-tunnel.service sdn-r1.service
Wants=network-online.target
[Service]
User=sdnportal
Group=sdnportal
WorkingDirectory=/opt/sdn-portal-paso4
Environment=PYTHONPATH=/opt/sdn-expo-exterior:/opt/sdn-portal-paso4
LoadCredential=ca.crt:/etc/sdn-p03/pki/ca.crt
LoadCredential=app-client.crt:/etc/sdn-p03/pki/app-client.crt
LoadCredential=app-client.key:/etc/sdn-p03/pki/app-client.key
ExecStart=/usr/bin/python3 /opt/sdn-expo-exterior/exterior_core.py daemon
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
[Install]
WantedBy=multi-user.target
'''
    install.write('/etc/systemd/system/sdn-expo-exterior.service',daemon)
    dropin='''[Service]
Environment=PYTHONPATH=/opt/sdn-expo-exterior:/opt/sdn-portal-paso4
ExecStart=
ExecStart=/usr/bin/gunicorn --workers 4 --threads 32 --bind 192.168.10.10:443 --certfile /etc/sdn-portal-paso4/server.crt --keyfile /etc/sdn-portal-paso4/server.key --ssl-version 2 --access-logfile - --error-logfile - --timeout 30 portal_exterior:app
'''
    install.write('/etc/systemd/system/sdn-portal.service.d/zzzz-expo-exterior.conf',dropin)
    run(['systemctl','daemon-reload']);run(['systemctl','enable','sdn-expo-exterior.service'])
    run(['systemctl','restart','sdn-expo-exterior.service'])
    try:run(['systemctl','restart','sdn-portal.service'])
    except subprocess.CalledProcessError:
        # Restore the prior portal entry point if the new worker cannot start.
        path=Path('/etc/systemd/system/sdn-portal.service.d/zzzz-expo-exterior.conf')
        previous=install.backup/path.relative_to('/')
        if previous.exists():shutil.copy2(previous,path)
        else:path.unlink(missing_ok=True)
        run(['systemctl','daemon-reload']);run(['systemctl','restart','sdn-portal.service'])
        run(['systemctl','stop','sdn-expo-exterior.service'])
        raise
    run(['systemctl','is-active','sdn-expo-exterior.service','sdn-portal.service'])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('node',choices=('gw','app','h4','h5','gateway-start'))
    parser.add_argument('--gateway-mac',default='fa:16:3e:d2:93:d8')
    parser.add_argument('--apply',action='store_true');args=parser.parse_args()
    if not args.apply:
        print('PREVIEW: '+args.node+'; identity '+EXTERNAL+'; no changes')
        print(gateway_rules() if args.node=='gw' else 'Private return route; app additionally installs the isolated external session overlay.')
        return
    if os.geteuid()!=0:raise SystemExit('Run this reviewed installer with sudo.')
    if args.node=='gateway-start':gateway_start();return
    expected={'gw':'gw','app':'app','h4':'h4','h5':'h5'}[args.node]
    if socket.gethostname().split('.')[0]!=expected:raise SystemExit('This installer targets '+expected)
    install=Install()
    if args.node=='gw':configure_gateway(install)
    elif args.node=='app':configure_app(install,args.gateway_mac)
    else:configure_return(install,'ens4')
    print('Installed '+args.node+'; backups: '+str(install.backup))


if __name__=='__main__':main()
