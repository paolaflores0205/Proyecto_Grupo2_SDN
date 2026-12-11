"""Transporte GRE de la copia perimetral por el enlace dedicado sw5-IDS."""
import subprocess
import socket
import sys
from pathlib import Path

def run(*args,check=True):return subprocess.run(args,capture_output=True,text=True,check=check)
def main(action):
    sw=socket.gethostname()=='sw5'
    if action=='start':
        if sw:
            run('ovs-vsctl','--may-exist','add-port','br-sdn','t5tx33','--','set','Interface','t5tx33','type=gre','ofport_request=6','options:local_ip=10.254.33.1','options:remote_ip=10.254.33.2','options:key=33','options:df_default=false')
            uuid=run('ovs-vsctl','get','Port','t5tx33','_uuid').stdout.strip()
            run('ovs-vsctl','set','Mirror','lab6-sw5-ids','output_port='+uuid)
            duplicate=run('ovs-vsctl','--data=bare','--no-heading','--columns=_uuid','find','Mirror','name=g2-p03-perimetro').stdout.strip()
            if duplicate:run('ovs-vsctl','--','remove','Bridge','br-sdn','mirrors',duplicate,'--','destroy','Mirror',duplicate)
            run('ovs-vsctl','--if-exists','del-port','br-sdn','ens7')
            run('ip','addr','replace','10.254.33.1/30','dev','ens7');run('ip','link','set','ens7','up')
        else:
            run('ip','addr','replace','10.254.33.2/30','dev','ens6');run('ip','link','set','ens6','up')
            if run('ip','link','show','t5rx33',check=False).returncode:
                run('ip','link','add','t5rx33','type','gretap','local','10.254.33.2','remote','10.254.33.1','key','33')
            Path('/proc/sys/net/ipv6/conf/t5rx33/disable_ipv6').write_text('1\n')
            run('ip','link','set','t5rx33','up')
    elif sw:
        run('ovs-vsctl','--may-exist','add-port','br-sdn','ens7','--','set','Interface','ens7','ofport_request=5')
        uuid=run('ovs-vsctl','get','Port','ens7','_uuid').stdout.strip();run('ovs-vsctl','set','Mirror','lab6-sw5-ids','output_port='+uuid)
        run('ovs-vsctl','--if-exists','del-port','br-sdn','t5tx33');run('ip','addr','del','10.254.33.1/30','dev','ens7',check=False)
    else:
        run('ip','link','del','t5rx33',check=False);run('ip','addr','del','10.254.33.2/30','dev','ens6',check=False)

if __name__=='__main__':main(sys.argv[1])
