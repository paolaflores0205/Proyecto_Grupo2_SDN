"""Only anonymous, summarized OpenFlow statistics. Poll while a viewer is present."""
import json, time, threading, http.client, re
from pathlib import Path
from collections import deque, Counter
import telemetry

hosts=json.loads(Path('/etc/sdn-g2/topology.json').read_text())['nodes']
inventory={}
for name in ('h1','h2','h3','h4','h5','app'):
    node=hosts[name]
    if re.fullmatch(r'[0-9a-fA-F:]{17}',node['mac']):
        inventory[name]=[int(node['ip'].split('.')[-1]),node['mac'][-5:]]
cache={}
deadline=0
def read():
    global deadline
    deadline=time.monotonic()+16
    now=time.time()
    payload={k:v for k,v in cache.copy().items() if 0<=now-v['at']<(13 if k=='ports' else 27)}
    return json.dumps(dict(payload,inventory=inventory,now=int(now)),allow_nan=False).encode()

def get(kind):
    conn=http.client.HTTPConnection('127.0.0.1',8080,timeout=4)
    try:
        conn.request('GET','/wm/core/switch/all/'+kind+'/json')
        reply=conn.getresponse()
        if reply.status!=200:raise ValueError()
        data=json.loads(reply.read(3_000_000))
        return {i:data[k] for i in range(1,6) if (k:='00:00:00:00:00:00:00:0'+str(i)) in data and isinstance(data[k],dict)}
    finally:conn.close()

def ports(raw,last,secs):
    current={}
    result={}
    for i,sw in raw.items():
        for group in sw.get('port_reply',[]):
            for p in group.get('port',[]):
                if not str(p['portNumber']).isdigit():continue
                key=f'{i}.{int(p["portNumber"])}'
                data=tuple(int(p[x]) for x in ('receiveBytes','transmitBytes','receivePackets','transmitPackets','durationSec'))
                current[key]=data
                rates=[None]*4
                if key in last and 0<secs<13 and all(x>=y for x,y in zip(data,last[key])):
                    rates=[round((x-y)/secs,2) for x,y in zip(data[:4],last[key])]
                result[key]=rates+list(data[2:4])
    return current,result

def flows(raw,last,elapsed):
    counts={}
    next_state={}
    increments=Counter()
    for i,sw in raw.items():
        if 'flows' not in sw:continue
        counts[i]=len(sw['flows'])
        if i not in (3,5):continue
        for f in sw['flows']:
            match=f.get('match',{})
            dst=match.get('ipv4_dst')
            tcp=str(match.get('tcp_dst',''))
            acts=f.get('instructions',{}).get('instruction_apply_actions',{}).get('actions','')
            for host,service,port in [('app','Portal','443'),('h5','LMS','443'),('h4','Notas','443'),('h4','Administración','8443')]:
                n=hosts[host]
                if n['switch']!=f'sw{i}' or dst!=n['ip'] or tcp!=port:continue
                if 'output='+str(n['port']) not in acts.split(','):continue
                client=next((h for h in ('h1','h2','h3') if hosts[h]['ip']==match.get('ipv4_src')),None)
                key=(i,f['cookie'],f['tableId'],json.dumps(match,sort_keys=True))
                value=int(f['packetCount'])
                next_state[key]=value
                if key in last and value>last[key] and elapsed<26:
                    increments[client,service,host,port]+=value-last[key]
    return next_state,counts,increments

def loop():
    previous,baseline={},{}
    mark=flowmark=0
    recent=deque(maxlen=16)
    changes=deque(maxlen=40)
    prior=None
    while True:
        if time.monotonic()>deadline:
            previous,baseline={},{}
            prior=None
            time.sleep(.35)
            continue
        start=time.monotonic()
        try:
            raw=get('port')
            t=time.monotonic()
            previous,values=ports(raw,previous,t-mark)
            mark=t
            cache['ports']=dict(at=time.time(),values=values)
        except Exception:pass
        if time.monotonic()-flowmark>7:
            try:
                raw=get('flow')
                baseline,counts,deltas=flows(raw,baseline,time.monotonic()-flowmark)
                for key,total in deltas.items():recent.appendleft([int(time.time()),*key,total])
                rules=telemetry.rules(raw)
                if 2 in counts:
                    current={tuple(r[:5]) for r in rules if r[2] in ('METER','DROP')}
                    if prior is not None:
                        for op,delta in [('alta',current-prior),('retiro',prior-current)]:
                            for src,dst,action,*_ in sorted(delta):
                                changes.appendleft([int(time.time()),op,src,dst,action])
                    prior=current
                else:prior=None
                cache['flows']=dict(at=time.time(),counts=counts,recent=list(recent),rules=rules,changes=list(changes),edge=telemetry.edge(raw))
            except Exception:pass
            flowmark=time.monotonic()
        time.sleep(max(1,3.5-(time.monotonic()-start)))
threading.Thread(target=loop,daemon=True).start()

def detector():
    while True:
        if time.monotonic()<deadline:
            try:cache['detector']=telemetry.detector()
            except Exception:cache.pop('detector',None)
            time.sleep(2)
        else:time.sleep(.5)
threading.Thread(target=detector,daemon=True).start()
