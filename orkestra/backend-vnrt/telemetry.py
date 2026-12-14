"""Read-only projections for the exhibit. Never pass through raw logs or flow text."""
import json,time,os,stat
from datetime import datetime
clients=('h1','h2','h3')
servers=('h4','h5')
names={'192.168.10.'+str(i):h for i,h in zip((1,2,3,102,101,10),clients+servers+('app',))}
def node(addr):
    return names.get(str(addr).removesuffix('/32'))
def number(v):
    return int(str(v),0)
def rules(raw):
    out=[]
    for f in raw.get(2,{}).get('flows',[]):
        try:
            m=f['match']
            src=node(m.get('ipv4_src'))
            if src not in clients:continue
            dst=node(m.get('ipv4_dst')) or 'other'
            instr=f['instructions']
            act='OTRA'
            if any('meter' in key.lower() for key in instr):act='METER'
            elif 'none' in instr or not instr:act='DROP'
            elif 'instruction_goto_table' in instr:act='TABLA'
            elif 'output=' in str(instr.get('instruction_apply_actions',{})):act='SALIDA'
            out.append([src,dst,act,number(f['tableId']),number(f['priority']),int(f['packetCount'])])
        except (KeyError,ValueError,TypeError):continue
    return sorted(out,key=lambda x:-x[4])[:120]

def readfile(name,size):
    fd=os.open('/var/lib/sdn-r4/'+name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):raise ValueError()
        f.seek(max(0,info.st_size-size))
        return f.read(size)

def detector():
    now=time.time()
    state=json.loads(readfile('state.json',1048576))
    ts=datetime.fromisoformat(state['ts_utc']).timestamp()
    if not -4<=now-ts<=20:raise ValueError()
    alerts=[]
    for a in state.get('active_suricata_alerts',[]):
        c,s=node(a.get('src_ip')),node(a.get('dest_ip'))
        if c in clients and s in servers:
            alerts.append([int(a['ts_epoch']),c,s,int(a.get('signature_id') or 0)])
    history=[]
    try:lines=readfile('events.jsonl',65536).splitlines()
    except OSError:lines=None
    for line in reversed(lines or []):
        try:
            e=json.loads(line)
            kind,stamp,dst=e['event'],int(e['ts_epoch']),e['server']
            if e.get('dry_run') or dst not in servers or not 0<=now-stamp<=900:continue
            if kind not in ('detect','expire','meter','mitigate','mitigate_l7','manual_unblock','escalate'):continue
            involved=[i.get('client') for i in e.get('culprits',[])] if kind=='detect' else [e.get('client')]
            for c in involved:
                if c in clients:history.append([stamp,kind,c,dst,e.get('verified') is True,bool(e.get('ids_signature'))])
        except (KeyError,TypeError,ValueError,AttributeError):continue
    holds=[[v['client'],v['server'],int(v['timeout_s']),bool(v.get('escalated')),int(v['remaining_s'])]
           for v in state.get('active_drops',[]) if v.get('client') in clients and v.get('server') in servers]
    return dict(at=ts,alerts=alerts,history=history[:60] if lines is not None else None,holds=holds)

def edge(raw):
    # Perimeter DROP candidates, not proof of which module installed them.
    if 'flows' not in raw.get(5,{}):return None
    out=[]
    for f in raw[5]['flows']:
        try:
            m,ins=f['match'],f['instructions']
            if ins and 'none' not in ins:continue
            if number(f['tableId'])!=0 or not number(f['hardTimeoutSec']):continue
            direction='in' if str(m.get('in_port'))=='3' and m.get('ipv4_src') else 'out' if m.get('ipv4_dst') else None
            if direction:
                out.append([direction,int(f['packetCount']),number(f['hardTimeoutSec']),int(f['durationSeconds'])])
        except (KeyError,ValueError,TypeError):continue
    return dict(total=len(out),rows=out[:12])
