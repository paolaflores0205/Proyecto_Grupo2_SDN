"""Descarga y verifica los materiales de desarrollo, sin sudo ni cambios de red."""
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tarfile
import urllib.request

STAGE=Path.home()/'sdn-codex-preparacion'
REPOSITORY='https://github.com/paolaflores0205/Proyecto_Grupo2_SDN.git'
BRANCH='expo_xpostem'
IMAGE_BYTES=1280*1024*1024
ROOT_RESERVE=700*1024*1024


def say(message):print(message,flush=True)


def main():
    if socket.gethostname().split('.')[0]!='h3':raise SystemExit('Este preparador sólo corresponde a H3.')
    STAGE.mkdir(mode=0o700,exist_ok=True)
    request=urllib.request.Request('https://api.github.com/repos/openai/codex/releases/latest',headers={'User-Agent':'sdn-h3-development-setup'})
    with urllib.request.urlopen(request,timeout=20) as response:release=json.load(response)
    asset=next(a for a in release['assets'] if a['name']=='codex-package-x86_64-unknown-linux-musl.tar.gz')
    expected=asset['digest'].removeprefix('sha256:')
    if len(expected)!=64:raise RuntimeError('El proveedor no publicó una huella SHA-256 válida.')
    archive=STAGE/asset['name']
    if shutil.disk_usage(STAGE).free<IMAGE_BYTES+ROOT_RESERVE+asset['size']:
        if not archive.exists():raise RuntimeError('Espacio insuficiente para preparar la imagen y conservar la reserva del sistema.')
    say('Versión oficial: '+release['tag_name']+'; descarga '+str(round(asset['size']/1024**2))+' MiB.')
    def digest(path):
        with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
    if not archive.exists() or digest(archive)!=expected:
        resume=['--continue-at','-'] if archive.exists() and archive.stat().st_size<asset['size'] else []
        subprocess.run(['curl','--fail','--location','--retry','2','--connect-timeout','10','--max-time','600',
                        '--limit-rate','2M','--silent','--show-error',*resume,asset['browser_download_url'],'-o',str(archive)],check=True)
    if digest(archive)!=expected:raise RuntimeError('La descarga no coincide con la huella oficial.')
    with tarfile.open(archive) as package:
        members=package.getmembers();unpacked=sum(member.size for member in members if member.isfile())
        names={member.name.removeprefix('./') for member in members}
        if not {'bin/codex','bin/codex-code-mode-host'}.issubset(names):raise RuntimeError('Paquete oficial inesperado.')
    if unpacked+256*1024*1024>IMAGE_BYTES:raise RuntimeError('El paquete dejaría demasiado poco espacio para los dos usuarios.')
    say('SHA-256 verificado; tamaño instalado '+str(round(unpacked/1024**2))+' MiB.')
    seed=STAGE/'repositorio'
    if not seed.exists():
        subprocess.run(['git','clone','--depth','1','--single-branch','--branch',BRANCH,REPOSITORY,str(seed)],check=True)
    elif subprocess.check_output(['git','-C',str(seed),'remote','get-url','origin'],text=True).strip()!=REPOSITORY:
        raise RuntimeError('El directorio de preparación contiene otro repositorio.')
    else:
        if subprocess.check_output(['git','-C',str(seed),'status','--porcelain'],text=True).strip():
            raise RuntimeError('La copia de preparación tiene cambios; se conserva para revisión.')
        if subprocess.check_output(['git','-C',str(seed),'branch','--show-current'],text=True).strip()!=BRANCH:
            raise RuntimeError('La copia de preparación está en otra rama.')
        subprocess.run(['git','-C',str(seed),'fetch','origin',BRANCH],check=True)
        subprocess.run(['git','-C',str(seed),'merge','--ff-only','FETCH_HEAD'],check=True)
    for name in ('luis.pub','companero.pub'):
        if not (STAGE/name).exists():raise RuntimeError('Falta clave pública: '+name)
        subprocess.run(['ssh-keygen','-lf',str(STAGE/name)],check=True)
    manifest={'release':release['tag_name'],'archive':archive.name,'sha256':expected,'unpacked_bytes':unpacked,
              'repository':REPOSITORY,'branch':BRANCH,'commit':subprocess.check_output(['git','-C',str(seed),'rev-parse','HEAD'],text=True).strip(),
              'image_bytes':IMAGE_BYTES,'root_reserve':ROOT_RESERVE}
    (STAGE/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    say('Materiales listos en '+str(STAGE)+'. Aún no se crearon cuentas ni se instaló Codex.')


if __name__=='__main__':main()
