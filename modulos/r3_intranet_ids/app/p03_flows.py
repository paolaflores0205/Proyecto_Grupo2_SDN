"""Permisos de ensayo con lease de 300 s; no modifica los permisos academicos."""
import argparse
import collections
import json
import time
import ipaddress
from pathlib import Path
from p03_tls import PrivateHTTPS
from floodlight import same_value, number, flow_rows

PREFIX='g2-p03-permit-'
def generate(config):
    top=config['topology'];nodes=dict(top['nodes']);nodes['gw']=config['gateway']
    rows=[]
    def route(a,b):
        queue=collections.deque([[a]])
        while queue:
            p=queue.popleft()
            if p[-1]==b:return p
            queue.extend(p+[n] for n in top['switches'][p[-1]]['links'] if n not in p)
        raise ValueError('Sin camino activo')
    def emit(case,origin,target,proto=None,port=None,source_ip=None,target_ip=None,arp=False):
        a,b=nodes[origin],nodes[target];path=route(a['switch'],b['switch'])
        for reverse in (False,True):
            for index,switch in enumerate(path):
                ingress=a['port'] if index==0 else top['switches'][switch]['links'][path[index-1]]
                egress=b['port'] if index==len(path)-1 else top['switches'][switch]['links'][path[index+1]]
                source,dest=(b,a) if reverse else (a,b)
                sip,dip=(target_ip or b['ip'],source_ip or a['ip']) if reverse else (source_ip or a['ip'],target_ip or b['ip'])
                fields={'in_port':str(egress if reverse else ingress),'eth_src':source['mac'],'eth_type':'0x0806' if arp else '0x0800'}
                if arp:fields.update(arp_spa=source['ip'],arp_tpa=dest['ip'])
                else:
                    fields.update(eth_dst=dest['mac'],ipv4_src=sip+'/32',ipv4_dst=dip+'/32',ip_proto=str(proto))
                    fields[('tcp' if proto==6 else 'udp')+('_src' if reverse else '_dst')]=str(port)
                rows.append(dict(switch=top['switches'][switch]['dpid'],name=PREFIX+case+'-'+str(len(rows)),table='0',priority='1501',active='true',idle_timeout='0',hard_timeout='300',actions='output='+str(ingress if reverse else egress),**fields))
    emit('I03','h3','h5',6,8080)
    for client,port in [('h2',5201),('h3',5202)]:
        for proto in (6,17):emit('R4',client,'h5',proto,port)
    emit('E02','gw','h5',6,8080,source_ip='203.0.113.2')
    emit('E04','h5','gw',6,8081,target_ip='203.0.113.2')
    emit('ARP','h5','gw',arp=True)
    return rows

def matches(rule,observed):
    keys={'in_port','eth_src','eth_dst','eth_type','ipv4_src','ipv4_dst','ip_proto','tcp_src','tcp_dst','udp_src','udp_dst','arp_spa','arp_tpa'}
    expected={k:v for k,v in rule.items() if k in keys}
    try:
        if set(observed['match'])!=set(expected):return False
        for k,v in expected.items():
            if k in {'arp_spa','arp_tpa'}:
                if ipaddress.IPv4Address(v)!=ipaddress.IPv4Address(observed['match'][k]):return False
            elif not same_value(k,v,observed['match'][k]):return False
        if number(observed['priority'])!=1501 or number(observed.get('tableId',observed.get('table_id',-1)))!=0:return False
        if number(observed['hardTimeoutSec'])!=300:return False
        ins=observed['instructions']
        if set(ins)!={'instruction_apply_actions'}:return False
        return ins['instruction_apply_actions']['actions'].replace('output:','output=')==rule['actions']
    except (KeyError,ValueError,TypeError):return False

def own_names(raw):
    result=set()
    if isinstance(raw,list):
        for v in raw:result.update(own_names(v))
    elif isinstance(raw,dict):
        for k,v in raw.items():
            if k.startswith(PREFIX):result.add(k)
            else:result.update(own_names(v))
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['show','apply','verify','retire']);p.add_argument('--config',default='/etc/sdn-p03/flows.json');p.add_argument('--record',required=True);a=p.parse_args()
    config=json.loads(Path(a.config).read_text());rules=generate(config);record=Path(a.record)
    if a.action=='show':print(json.dumps(rules,indent=2));return
    api=PrivateHTTPS();present=own_names(api('/wm/staticflowpusher/list/all/json'))
    if a.action=='apply':
        if present:raise RuntimeError('Retirar y comprobar el ensayo anterior antes de aplicar')
        record.write_text(json.dumps(rules,indent=2))
        installed=[]
        try:
            for rule in rules:
                installed.append(rule['name']);reply=api('/wm/staticflowpusher/json','POST',rule)
                if 'pushed' not in str(reply).lower():raise RuntimeError('Regla rechazada')
        except Exception:
            for name in installed:api('/wm/staticflowpusher/json','DELETE',{'name':name})
            raise
    if a.action in ['apply','verify']:
        end=time.monotonic()+12
        while True:
            actual=api('/wm/core/switch/all/flow/json')
            missing=[r['name'] for r in rules if not any(matches(r,x) for x in flow_rows(actual.get(r['switch'],{})))]
            if not missing:break
            if time.monotonic()>end:raise RuntimeError('Faltan reglas efectivas: '+','.join(missing[:4]))
            time.sleep(.2)
        print(json.dumps({'status':'EFFECTIVE_RULES_VERIFIED','own_rules':len(rules),'switches':list(config['topology']['switches']),'lease_seconds':300}));return
    recorded=json.loads(record.read_text())
    if recorded!=rules:raise RuntimeError('El manifiesto registrado no coincide con el actual')
    for rule in recorded:
        if rule['name'] in present:api('/wm/staticflowpusher/json','DELETE',{'name':rule['name']})
    if own_names(api('/wm/staticflowpusher/list/all/json')):raise RuntimeError('Persisten definiciones propias')
    print(json.dumps({'status':'OWN_RULES_RETIRED','count':len(recorded)}))

if __name__=='__main__':main()
