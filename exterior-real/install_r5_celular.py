"""Entrada HTTP de ensayo y firma acotada al celular. Vista previa sin --apply."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
RULE_PATH = Path('/etc/suricata/rules/g2-r5-celular.rules')
YAML = Path('/etc/suricata/suricata.yaml')
NAT = Path('/etc/sdn-expo-exterior/gateway.nft')


def run(command, **kwargs):
    return subprocess.run(command, check=True, capture_output=True, text=True, **kwargs)


def gateway_text(original, uid):
    from install_exterior import gateway_rules
    baseline = gateway_rules(uid)
    extra = f'  ip daddr 192.168.0.1 meta skuid {{ 0, {uid} }} tcp dport 65104 ct mark set 0x47525770 dnat to 192.168.10.101:8080\n'
    extended = baseline.replace(' }\n chain postrouting', extra+' }\n chain postrouting', 1)
    if original not in (baseline, extended):
        raise RuntimeError('La tabla NAT propia cambió; se conserva para revisión.')
    return extended


def ids_text(original):
    entry = '  - '+str(RULE_PATH)+'\n'
    if entry in original:
        return original
    header = re.compile(r'^rule-files:[ \t]*\n', re.MULTILINE)
    if len(header.findall(original)) != 1:
        raise RuntimeError('No se encontró una única lista de reglas; no se modifica YAML.')
    return header.sub(lambda match: match.group()+entry, original, count=1)


def backup(paths):
    folder = Path('/var/backups/sdn-r5-celular')/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    folder.mkdir(parents=True, mode=0o700)
    for path in paths:
        if path.exists():shutil.copy2(path, folder/path.name)
    return folder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('node', choices=('gw','ids'))
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    expected = 'gw' if args.node=='gw' else 'suricata'
    hostname = socket.gethostname().split('.')[0]
    if args.node=='gw':
        uid = int(run(['id','-u','ubuntu']).stdout)
        proposed = gateway_text(NAT.read_text(), uid)
        print(proposed)
    else:
        proposed = ids_text(YAML.read_text())
        rule = (ROOT/'r5_celular.rules').read_text()
        if RULE_PATH.exists() and RULE_PATH.read_text()!=rule:
            raise RuntimeError('El archivo de firma ya existe con otro contenido.')
        print(json.dumps({'rule_file':str(RULE_PATH),'signature':rule.strip(),'reload':'SIGUSR2, sin reiniciar Suricata'}))
    if not args.apply:return
    if os.geteuid()!=0:raise SystemExit('Ejecuta --apply con sudo en la terminal de esta VM.')
    # El sensor fue confirmado como host suricata en el inventario; se admite ids como alias.
    if hostname not in ((expected,) if args.node=='gw' else ('suricata','ids')):
        raise SystemExit('Hostname inesperado: '+hostname)
    if args.node=='gw':
        batch = 'delete table ip g2_expo_native\n'+proposed
        run(['/usr/sbin/nft','-c','-f','-'], input=batch)
        saved = backup([NAT])
        NAT.write_text(proposed)
        try:run(['/usr/sbin/nft','-f','-'], input=batch)
        except Exception:
            shutil.copy2(saved/NAT.name, NAT)
            raise
    else:
        saved = backup([YAML,RULE_PATH])
        existed = RULE_PATH.exists()
        RULE_PATH.parent.mkdir(parents=True,exist_ok=True)
        RULE_PATH.write_text(rule);RULE_PATH.chmod(0o644)
        try:
            with tempfile.NamedTemporaryFile(mode='w',dir=YAML.parent,prefix='.r5-celular-',suffix='.yaml',delete=False) as check:
                check.write(proposed)
                candidate = Path(check.name)
            try:run(['/usr/bin/suricata','-T','-c',str(candidate),'-l',str(saved)])
            finally:candidate.unlink(missing_ok=True)
            YAML.write_text(proposed)
            main_pid = int(run(['systemctl','show','suricata','--property=MainPID','--value']).stdout)
            if main_pid<=1:raise RuntimeError('Suricata principal no está activo.')
            os.kill(main_pid,signal.SIGUSR2)
        except Exception:
            shutil.copy2(saved/YAML.name,YAML)
            if existed:shutil.copy2(saved/RULE_PATH.name,RULE_PATH)
            else:RULE_PATH.unlink(missing_ok=True)
            raise
    print(json.dumps({'installed':args.node,'backup':str(saved)}))


if __name__=='__main__':main()
