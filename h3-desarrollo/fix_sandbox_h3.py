"""Prepara el perfil Ubuntu de bwrap para el ejecutable privado de H3; --apply requiere sudo."""
import argparse
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import socket
import subprocess
import tarfile
import uuid

from install_h3 import BASE,SETTINGS,STATE,USERS,network_state,run,write

MATERIAL=Path('/home/ubuntu/sdn-codex-preparacion/apparmor-material')
HELPER=BASE/'runtime/codex-resources/bwrap'
LINK=BASE/'runtime/codex-path/bwrap'
PROFILE=Path('/etc/apparmor.d/sdn-codex-bwrap')
SOURCE='./usr/share/apparmor/extra-profiles/bwrap-userns-restrict'
NOTICE='# Ubuntu bwrap-userns-restrict; scoped to the root-owned H3 Codex helper.\n'


def digest(path):
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def scoped_profile(source):
    if 'abi <abi/4.0>,' not in source:raise RuntimeError('ABI del perfil no revisada.')
    if source.count('profile bwrap /usr/bin/bwrap flags=(attach_disconnected) {')!=1:raise RuntimeError('Perfil Ubuntu inesperado.')
    if source.count('profile unpriv_bwrap flags=(attach_disconnected) {')!=1:raise RuntimeError('Subperfil Ubuntu inesperado.')
    if 'audit deny capability,' not in source:raise RuntimeError('Falta el límite de capacidades de los hijos.')
    value=source.replace('unpriv_bwrap','sdn_codex_unpriv_bwrap')
    value=value.replace('profile bwrap /usr/bin/bwrap','profile sdn_codex_bwrap '+str(HELPER))
    value=value.replace('-> bwrap//&','-> sdn_codex_bwrap//&')
    value=value.replace('<local/bwrap-userns-restrict>','<local/sdn-codex-bwrap>')
    if '/usr/bin/bwrap' in value:raise RuntimeError('El perfil todavía afecta a bwrap del sistema.')
    return NOTICE+value


def from_deb(package):
    stream=subprocess.run(['dpkg-deb','--fsys-tarfile',str(package)],check=True,capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(stream)) as archive:
        member=archive.getmember(SOURCE)
        if not member.isfile() or member.size>16384:raise RuntimeError('Perfil del paquete inesperado.')
        return scoped_profile(archive.extractfile(member).read().decode('utf-8'))


def sandbox_command(code):
    # The diagnostic CLI defaults to read-only independently of sandbox_mode.
    # Select the built-in workspace policy explicitly for this write probe.
    return [str(BASE/'runtime/bin/codex'),'sandbox','-P',':workspace','--','/usr/bin/python3','-c',code]


def prepare():
    MATERIAL.mkdir(mode=0o700,parents=True,exist_ok=True)
    metadata=run(['apt-cache','show','--no-all-versions','apparmor-profiles']).split('\n\n')[0]
    fields=dict(line.split(': ',1) for line in metadata.splitlines() if ': ' in line and not line.startswith(' '))
    version=fields['Version'];name=Path(fields['Filename']).name;expected=fields['SHA256']
    package=MATERIAL/name
    run(['apt-get','download','apparmor-profiles='+version],cwd=MATERIAL)
    if digest(package)!=expected:raise RuntimeError('El paquete no coincide con el SHA-256 de los índices APT.')
    content=from_deb(package)
    write(MATERIAL/'sdn-codex-bwrap',content)
    manifest={'package':name,'version':version,'sha256':expected,'profile_sha256':hashlib.sha256(content.encode()).hexdigest()}
    write(MATERIAL/'manifest.json',json.dumps(manifest,indent=2)+'\n',0o600)
    run(['apparmor_parser','--skip-kernel-load','--skip-read-cache',str(MATERIAL/'sdn-codex-bwrap')])
    print('Perfil compilado sin cargarlo en el kernel. '+json.dumps(manifest),flush=True)


def verify_sandbox(accounts,*,systemd=True):
    host_network=os.readlink('/proc/self/ns/net')
    for account in accounts:
        unique=uuid.uuid4().hex
        inside=BASE/'proyecto'/('.h3-sandbox-'+unique)
        outside=Path(account['home'])/('.h3-outside-'+unique)
        code=f'''import errno,os
from pathlib import Path
inside=Path({str(inside)!r});outside=Path({str(outside)!r})
inside.write_text('ok');inside.unlink()
try:
    outside.write_text('unexpected')
except OSError as error:
    assert error.errno in (errno.EACCES,errno.EPERM,errno.EROFS),error
else:
    raise AssertionError('Se permitió escribir fuera del proyecto')
assert os.readlink('/proc/self/ns/net')!={host_network!r},'La red del comando no quedó aislada'
print('Carpeta escribible, exterior protegido y namespace de red separado')
'''
        prefix=['systemd-run','--quiet','--wait','--pipe','--collect','--unit=sdn-codex-sandbox-'+unique,
                '--slice=user-'+str(account['uid'])+'.slice','-p','User='+account['name'],
                '-p','WorkingDirectory='+str(BASE/'proyecto'),
                '-p','Environment=PATH='+str(BASE/'runtime/bin')+':'+str(BASE/'runtime/codex-path')+':/usr/bin:/bin']
        if not systemd:prefix=[]
        try:
            result=run(prefix+sandbox_command(code),cwd=BASE/'proyecto')
            print(account['name']+': '+result.strip(),flush=True)
        finally:
            inside.unlink(missing_ok=True);outside.unlink(missing_ok=True)


def apply():
    if os.geteuid()!=0:raise SystemExit('Este ajuste necesita sudo para cargar un perfil AppArmor.')
    state=json.loads(STATE.read_text())
    if not state.get('complete'):raise RuntimeError('Completar primero la instalación de H3.')
    manifest=json.loads((MATERIAL/'manifest.json').read_text())
    name=manifest['package']
    if not re.fullmatch(r'apparmor-profiles_[a-zA-Z0-9_.+%:~-]+_all\.deb',name):raise RuntimeError('Ruta de paquete no válida.')
    package=MATERIAL/name
    if digest(package)!=manifest['sha256']:raise RuntimeError('SHA-256 del paquete no coincide.')
    content=from_deb(package)
    if hashlib.sha256(content.encode()).hexdigest()!=manifest['profile_sha256']:raise RuntimeError('El perfil difiere del revisado.')
    for path in (HELPER,HELPER.parent,LINK.parent):
        if path.stat().st_uid!=0 or path.stat().st_mode&0o022:raise RuntimeError('Runtime modificable por una cuenta de desarrollo.')
    if PROFILE.exists() and PROFILE.read_text()!=content:raise RuntimeError('Se conserva el perfil existente, que tiene otro contenido.')
    if (LINK.exists() or LINK.is_symlink()) and (not LINK.is_symlink() or LINK.resolve()!=HELPER):raise RuntimeError('Existe otro ejecutable bwrap en el PATH privado.')
    before=network_state()
    restriction=run(['sysctl','-n','kernel.apparmor_restrict_unprivileged_userns']).strip()
    write(PROFILE,content)
    run(['apparmor_parser','-r',str(PROFILE)])
    if not LINK.is_symlink():LINK.symlink_to('../codex-resources/bwrap')
    verify_sandbox(state['accounts'])
    if network_state()!=before:raise RuntimeError('La red cambió durante la comprobación; revisar.')
    if run(['sysctl','-n','kernel.apparmor_restrict_unprivileged_userns']).strip()!=restriction:raise RuntimeError('Cambió la restricción global; revisar.')
    write(SETTINGS/'sandbox.json',json.dumps({'verified':True,'profile':str(PROFILE),'helper':str(HELPER),
          'ubuntu_profile_version':manifest['version'],'global_restriction':restriction,'network_unchanged':True},indent=2)+'\n')
    print('Sandbox de ambas cuentas verificado; red y restricción global conservadas.',flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    actions=parser.add_mutually_exclusive_group()
    actions.add_argument('--apply',action='store_true')
    actions.add_argument('--check',action='store_true',help='Comprueba el sandbox de la cuenta actual, sin sudo ni cambios de política.')
    args=parser.parse_args()
    if socket.gethostname().split('.')[0]!='h3':raise SystemExit('Sólo corresponde a H3.')
    if args.apply:apply()
    elif args.check:
        user=pwd.getpwuid(os.geteuid())
        if user.pw_name not in {name for name,_ in USERS}:raise SystemExit('Ejecuta --check desde tu cuenta sdn-luis o sdn-companero.')
        verify_sandbox([{'name':user.pw_name,'uid':user.pw_uid,'home':user.pw_dir}],systemd=False)
    else:prepare()


if __name__=='__main__':main()
