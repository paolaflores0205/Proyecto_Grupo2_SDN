"""Desarrollo compartido en H3. Vista previa por defecto; --apply requiere sudo."""
import argparse
from datetime import datetime,timezone
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import subprocess
import tarfile
import uuid

STAGE=Path('/home/ubuntu/sdn-codex-preparacion')
BASE=Path('/srv/sdn-codex')
IMAGE=Path('/var/lib/sdn-codex-dev/desarrollo.ext4')
SETTINGS=Path('/etc/sdn-codex-dev')
STATE=SETTINGS/'estado.json'
PAUSED=SETTINGS/'pausado'
SHELL=Path('/usr/local/libexec/sdn-codex-shell')
GROUP='sdn-codigo'
USERS=(('sdn-luis','luis.pub'),('sdn-companero','companero.pub'))
IMAGE_BYTES=1280*1024*1024
ROOT_RESERVE=700*1024*1024
MEMORY_BYTES=480*1024*1024
LIMITS='''# Managed by sdn-codex-dev; only this development user.
[Slice]
CPUQuota=15%
CPUWeight=10
MemoryHigh=384M
MemoryMax=480M
MemorySwapMax=0
TasksMax=128
IOWeight=10
'''
SHELL_TEXT='''#!/bin/sh
if test -e /etc/sdn-codex-dev/pausado; then
  echo "Desarrollo de H3 pausado por el operador. La red SDN sigue funcionando." >&2
  exit 75
fi
umask 0002
export PATH="/srv/sdn-codex/runtime/bin:/srv/sdn-codex/runtime/codex-path:/usr/local/bin:/usr/bin:/bin"
exec /bin/bash --login "$@"
'''
CONFIG='''approval_policy = "on-request"
sandbox_mode = "workspace-write"
cli_auth_credentials_store = "file"
[sandbox_workspace_write]
network_access = false
[projects."/srv/sdn-codex/proyecto"]
trust_level = "trusted"
'''
GUIDANCE='''Este usuario trabaja en una copia de desarrollo del proyecto SDN en H3.
El proyecto compartido está en /srv/sdn-codex/proyecto; las credenciales de cada usuario son privadas.
Conserva las interfaces, rutas, firewall y papel de H3 como cliente. No despliegues ni modifiques /etc, /opt o servicios de las otras VMs sin una instrucción explícita del operador.
La otra persona puede editar la misma carpeta: coordina archivos o turnos, revisa git diff antes de modificar y no resetees cambios ajenos.
Las herramientas Windows del stand se prueban en la laptop; esta VM Linux sirve para código y pruebas compatibles.
'''


def run(command,**kwargs):
    result=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',**kwargs)
    if result.returncode:raise RuntimeError(str(command[0])+': '+(result.stderr or result.stdout)[-2500:])
    return result.stdout


def network_state():
    addresses=json.loads(run(['ip','-j','address']))
    routes=json.loads(run(['ip','-j','route']))
    return {'addresses':sorted((row['ifname'],a['family'],a['local'],a['prefixlen']) for row in addresses for a in row.get('addr_info',[])),
            'routes':sorted((r.get('dst','default'),r.get('gateway',''),r.get('dev',''),str(r.get('table','main'))) for r in routes)}


def inspect_stage():
    manifest=json.loads((STAGE/'manifest.json').read_text())
    if manifest['image_bytes']!=IMAGE_BYTES or manifest['root_reserve']!=ROOT_RESERVE:raise RuntimeError('Tamaño de almacenamiento inesperado.')
    archive=STAGE/manifest['archive']
    if archive.parent!=STAGE or not re.fullmatch(r'codex-package-[a-zA-Z0-9_.-]+\.tar\.gz',archive.name):raise RuntimeError('Ruta de paquete inesperada.')
    with archive.open('rb') as stream:
        if hashlib.file_digest(stream,'sha256').hexdigest()!=manifest['sha256']:raise RuntimeError('SHA-256 del paquete no coincide.')
    with tarfile.open(archive) as package:
        members=package.getmembers()
        total=sum(row.size for row in members if row.isfile())
        names={row.name.removeprefix('./') for row in members if row.isfile()}
    if not {'bin/codex','bin/codex-code-mode-host','codex-path/rg'}.issubset(names):raise RuntimeError('Faltan ejecutables del paquete oficial.')
    if total+256*1024*1024>IMAGE_BYTES:raise RuntimeError('El paquete no deja espacio suficiente para las cuentas.')
    for _,key in USERS:
        value=(STAGE/key).read_text().strip()
        if not re.fullmatch(r'ssh-(?:ed25519|rsa) [A-Za-z0-9+/=]+(?: [^\r\n]+)?',value):raise RuntimeError('Clave pública no válida: '+key)
        run(['ssh-keygen','-lf',str(STAGE/key)])
    seed=STAGE/'repositorio'
    if run(['git','-C',str(seed),'rev-parse','HEAD']).strip()!=manifest['commit']:raise RuntimeError('La copia del proyecto no coincide con el commit preparado.')
    if run(['git','-C',str(seed),'status','--porcelain']).strip():raise RuntimeError('La copia de preparación tiene cambios; se conserva para revisión.')
    return manifest,archive


def write(path,value,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(value,encoding='utf-8')
    path.chmod(mode)


def slice_path(uid):return Path('/etc/systemd/system')/('user-'+str(uid)+'.slice.d')/'90-sdn-codex.conf'


def user_file(home,name,content,uid,gid,mode=0o600):
    target=home/name
    write(target,content,mode)
    os.chown(target,uid,gid)


def prepare_storage():
    IMAGE.parent.mkdir(parents=True,exist_ok=True)
    BASE.mkdir(parents=True,exist_ok=True)
    if not IMAGE.exists():
        if any(BASE.iterdir()):raise RuntimeError('El destino no está vacío; se conserva sin montar encima.')
        if shutil.disk_usage('/').free<IMAGE_BYTES+ROOT_RESERVE:raise RuntimeError('No se conserva la reserva de disco del sistema.')
        descriptor=os.open(IMAGE,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(descriptor)
        run(['fallocate','-l',str(IMAGE_BYTES),str(IMAGE)])
        run(['mkfs.ext4','-q','-F','-L','SDNCODEXDEV',str(IMAGE)])
    unit=run(['systemd-escape','--path','--suffix=mount',str(BASE)]).strip()
    content=f'''[Unit]
Description=Bounded development storage for H3 Codex users
[Mount]
What={IMAGE}
Where={BASE}
Type=ext4
Options=loop,nodev,nosuid,noatime
TimeoutSec=15
[Install]
WantedBy=multi-user.target
'''
    target=Path('/etc/systemd/system')/unit
    if target.exists() and target.read_text()!=content:raise RuntimeError('Ya existe otra unidad de montaje con ese nombre.')
    write(target,content)
    run(['systemctl','daemon-reload'])
    run(['systemctl','enable','--now',unit])
    actual=json.loads(run(['findmnt','-J','--target',str(BASE)]))['filesystems'][0]
    if actual['target']!=str(BASE) or actual['fstype']!='ext4':raise RuntimeError('El directorio no está en el disco acotado esperado.')
    return unit


def create_users():
    try:shared=grp.getgrnam(GROUP)
    except KeyError:run(['groupadd',GROUP]);shared=grp.getgrnam(GROUP)
    write(SHELL,SHELL_TEXT,0o755)
    (BASE/'home').mkdir(exist_ok=True);(BASE/'home').chmod(0o711)
    records=[]
    for name,key in USERS:
        home=BASE/'home'/name
        try:
            user=pwd.getpwnam(name)
            if user.pw_dir!=str(home) or user.pw_shell!=str(SHELL):raise RuntimeError('El nombre de usuario ya pertenece a otra cuenta: '+name)
        except KeyError:
            run(['useradd','--create-home','--user-group','--home-dir',str(home),'--shell',str(SHELL),'--groups',GROUP,name])
            user=pwd.getpwnam(name)
        if user.pw_uid<=1000:raise RuntimeError('El usuario de desarrollo coincide con una cuenta reservada: '+name)
        if 'sudo' in run(['id','-nG',name]).split():raise RuntimeError('La cuenta de desarrollo tiene sudo inesperadamente.')
        home.chmod(0o700)
        write(slice_path(user.pw_uid),LIMITS)
        for directory in (home/'.ssh',home/'.codex',home/'.local',home/'.local/bin'):
            directory.mkdir(parents=True,exist_ok=True);directory.chmod(0o700);os.chown(directory,user.pw_uid,user.pw_gid)
        user_file(home,Path('.codex/config.toml'),CONFIG,user.pw_uid,user.pw_gid)
        user_file(home,Path('.codex/AGENTS.md'),GUIDANCE,user.pw_uid,user.pw_gid)
        user_file(home,Path('.gitconfig'),'[safe]\n\tdirectory = /srv/sdn-codex/proyecto\n',user.pw_uid,user.pw_gid)
        profile=home/'.profile'
        previous=profile.read_text() if profile.exists() else ''
        marker='# SDN shared development PATH'
        if marker not in previous:
            previous+='\n'+marker+'\nexport PATH="/srv/sdn-codex/runtime/bin:/srv/sdn-codex/runtime/codex-path:$HOME/.local/bin:$PATH"\numask 0002\n'
            user_file(home,Path('.profile'),previous,user.pw_uid,user.pw_gid,0o644)
        records.append({'name':name,'uid':user.pw_uid,'gid':user.pw_gid,'home':str(home),'key_file':key})
    return records,shared.gr_gid


def prepare_repository(gid):
    destination=BASE/'proyecto'
    if not destination.exists():
        shutil.copytree(STAGE/'repositorio',destination,symlinks=True)
        for path in [destination,*destination.rglob('*')]:
            if path.is_symlink():continue
            os.chown(path,0,gid)
            path.chmod(0o2770 if path.is_dir() else (path.stat().st_mode&0o111)|0o660)
        run(['git','-c','safe.directory='+str(destination),'-C',str(destination),'config','core.sharedRepository','group'])
    elif not (destination/'.git').is_dir():raise RuntimeError('El destino contiene otro proyecto; no se reemplaza.')
    return destination


def smoke(users,repository):
    probe=repository/('.h3-codex-prueba-'+uuid.uuid4().hex)
    try:
        for index,user in enumerate(users):
            command="from pathlib import Path;p=Path("+repr(str(probe))+");"
            command+="p.write_text('uno')" if index==0 else "assert p.read_text()=='uno';p.write_text('dos')"
            unit='sdn-codex-smoke-'+uuid.uuid4().hex
            prefix=['systemd-run','--quiet','--wait','--pipe','--collect','--unit='+unit,
                    '--slice=user-'+str(user['uid'])+'.slice','-p','User='+user['name'],'-p','UMask=0002']
            run(prefix+['/usr/bin/python3','-c',command])
            version=run([part if not part.startswith('--unit=') else '--unit=sdn-codex-version-'+uuid.uuid4().hex for part in prefix]+[str(BASE/'runtime/bin/codex'),'--version']).strip()
            if 'codex' not in version.lower():raise RuntimeError('No responde el ejecutable oficial de Codex.')
            memory=run(['systemctl','show','user-'+str(user['uid'])+'.slice','-p','MemoryMax','--value']).strip()
            if int(memory)!=MEMORY_BYTES:raise RuntimeError('No se aplicó el límite de memoria del usuario.')
            print(user['name']+': '+version+'; memoria máxima '+memory,flush=True)
    finally:probe.unlink(missing_ok=True)


def status():
    if not STATE.exists():print('Desarrollo H3 aún no instalado.');return
    state=json.loads(STATE.read_text())
    print(json.dumps({'installed':state.get('complete',False),'paused':PAUSED.exists(),'release':state.get('release'),
                      'project':str(BASE/'proyecto'),'accounts':state.get('accounts',[]),
                      'root_free_mib':round(shutil.disk_usage('/').free/1024**2),
                      'development_free_mib':round(shutil.disk_usage(BASE).free/1024**2)},indent=2))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    actions=parser.add_mutually_exclusive_group()
    for name in ('apply','status','pause','resume'):actions.add_argument('--'+name,action='store_true')
    args=parser.parse_args()
    if socket.gethostname().split('.')[0]!='h3':raise SystemExit('Este instalador sólo corresponde a H3.')
    if args.status:status();return
    if args.pause or args.resume:
        if os.geteuid()!=0:raise SystemExit('El control de los usuarios requiere sudo del operador.')
        if not STATE.exists():raise SystemExit('Todavía no está instalado.')
        if args.pause:
            PAUSED.touch()
            for name,_ in USERS:subprocess.run(['loginctl','terminate-user',name],capture_output=True)
            print('Desarrollo detenido. Nuevos accesos de desarrollo bloqueados hasta --resume.')
        else:PAUSED.unlink(missing_ok=True);print('Accesos de desarrollo habilitados.')
        return
    manifest,archive=inspect_stage()
    print(json.dumps({'host':'h3','release':manifest['release'],'project':str(BASE/'proyecto'),
                      'accounts':[name for name,_ in USERS],'disk_mib':1280,'root_reserve_mib':700,
                      'per_account':{'cpu_percent':15,'memory_mib':480,'tasks':128},
                      'network_changes':False,'sudo_for_developers':False},indent=2),flush=True)
    if not args.apply:return
    if os.geteuid()!=0:raise SystemExit('Usa sudo con --apply en la terminal de H3.')
    before=network_state()
    SETTINGS.mkdir(mode=0o755,exist_ok=True)
    if IMAGE.exists() and not STATE.exists():raise SystemExit('La imagen ya existe sin registro de propiedad; se conserva para revisión.')
    previous=json.loads(STATE.read_text()) if STATE.exists() else {}
    if previous.get('complete'):raise SystemExit('Ya está instalado; utiliza --status, --pause o --resume. No se sobrescriben datos ni credenciales.')
    write(STATE,json.dumps({'complete':False,'release':manifest['release']}))
    PAUSED.touch()
    try:
        unit=prepare_storage()
        runtime=BASE/'runtime'
        if not runtime.exists():
            runtime.mkdir()
            with tarfile.open(archive) as package:package.extractall(runtime,filter='data')
        for executable in ('bin/codex','bin/codex-code-mode-host','codex-path/rg','bin/codex-exec-server','codex-resources/bwrap'):
            (runtime/executable).chmod(0o755)
        users,gid=create_users()
        repository=prepare_repository(gid)
        run(['systemctl','daemon-reload'])
        smoke(users,repository)
        if network_state()!=before:raise RuntimeError('Cambió el estado de red durante la instalación; desarrollo permanece pausado para revisar.')
        for user in users:
            home=Path(user['home'])
            user_file(home,Path('.ssh/authorized_keys'),(STAGE/user['key_file']).read_text().strip()+'\n',user['uid'],user['gid'])
        write(STATE,json.dumps({'complete':True,'release':manifest['release'],'accounts':users,'mount_unit':unit,
                              'installed_at':datetime.now(timezone.utc).isoformat(),'network_unchanged':True,
                              'source_commit':manifest['commit']},indent=2)+'\n')
        shutil.copy2(__file__,SETTINGS/'install_h3.py')
        PAUSED.unlink(missing_ok=True)
        print('Instalado. Red sin cambios y pruebas de carpeta compartida/Codex correctas. Falta el inicio de sesión personal de cada cuenta.',flush=True)
        status()
    except Exception:
        print('Instalación incompleta; desarrollo pausado. No se han reiniciado servicios SDN.',flush=True)
        raise


if __name__=='__main__':main()
