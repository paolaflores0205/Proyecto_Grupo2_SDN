"""Lecturas acotadas de Suricata, R5 y sw5 para el panel local del expositor."""
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime
import hashlib
import ipaddress
import json
import math
import subprocess
import threading
import time

APP_READ = r'''
import json,time,urllib.request,urllib.parse
from datetime import datetime,timezone,timedelta
out={}
def read(key,url):
    try:
        with urllib.request.urlopen(url,timeout=4) as response:out[key]=json.load(response)
    except Exception:out[key]=None
base='http://127.0.0.1:9451/r5/'
read('health',base+'health')
read('blocks',base+'blocks')
since=(datetime.now(timezone.utc)-timedelta(minutes=15)).isoformat()
read('incidents',base+'incidents?since='+urllib.parse.quote(since))
if isinstance(out['incidents'],list):out['incidents']=out['incidents'][-40:]
read('flows','http://127.0.0.1:8080/wm/core/switch/00:00:00:00:00:00:00:05/flow/json')
if isinstance(out['flows'],dict):
    row=out['flows'].get('00:00:00:00:00:00:00:05',out['flows'])
    out['flows']=[f for f in row.get('flows',[]) if str(f.get('priority')) in ('32000','0x7d00')][:160]
print(json.dumps(out))
'''

IDS_READ = r'''
import json,os,stat,time,ipaddress
from datetime import datetime
path='/var/log/suricata/eve.json'
try:
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):raise ValueError()
        offset=max(0,info.st_size-8388608)
        stream.seek(offset);lines=stream.read(8388608).splitlines()
    if offset:lines=lines[1:]
    alerts=[]
    for line in reversed(lines):
        try:record=json.loads(line)
        except (ValueError,TypeError):continue
        if record.get('event_type')!='alert':continue
        try:
            when=datetime.fromisoformat(record['timestamp']).timestamp()
            if not -5<=time.time()-when<=900:continue
            internal=lambda value:any(ipaddress.ip_address(value) in ipaddress.ip_network(net) for net in ('192.168.0.0/24','192.168.10.0/24'))
            if internal(record['src_ip'])==internal(record['dest_ip']):continue
        except (KeyError,ValueError,TypeError):continue
        alert=record.get('alert') or {}
        alerts.append({k:record.get(k) for k in ('timestamp','flow_id','src_ip','src_port','dest_ip','dest_port','proto')}|
          {'sid':alert.get('signature_id'),'signature':alert.get('signature'),'severity':alert.get('severity')})
        if len(alerts)>=100:break
    print(json.dumps({'ok':True,'alerts':alerts}))
except Exception:print(json.dumps({'ok':False,'alerts':[]}))
'''


def timestamp(value):
    try:
        result=datetime.fromisoformat(str(value).replace('Z','+00:00')).timestamp()
        return result if math.isfinite(result) else None
    except (TypeError,ValueError,OverflowError):return None


def ipv4(value):
    try:return str(ipaddress.IPv4Address(str(value).split('/')[0]))
    except ipaddress.AddressValueError:return None


def number(value,default=0):
    try:
        text=str(value).lower()
        while text.startswith('0x0x'):text=text[2:]
        return max(0,int(text,16) if text.startswith('0x') else int(text))
    except (ValueError,TypeError):return default


def text(value,limit=180):return str(value or '')[:limit]


def perimeter(src,dst):
    if not src or not dst:return False
    internal=lambda ip:ipaddress.ip_address(ip) in ipaddress.ip_network('192.168.10.0/24') or ipaddress.ip_address(ip) in ipaddress.ip_network('192.168.0.0/24')
    return internal(src)!=internal(dst)


def project_alerts(raw,now):
    out=[]
    for record in raw.get('alerts',[]):
        if not isinstance(record,dict):continue
        at=timestamp(record.get('timestamp'));src=ipv4(record.get('src_ip'));dst=ipv4(record.get('dest_ip'))
        if at is None or not -5<=now-at<=900 or not perimeter(src,dst):continue
        sid=number(record.get('sid'))
        if not sid:continue
        identity='|'.join(str(record.get(k,'')) for k in ('timestamp','flow_id','src_ip','src_port','dest_ip','dest_port','sid'))
        out.append({'id':hashlib.sha256(identity.encode()).hexdigest()[:20],'at':at,'src':src,'dst':dst,
                    'port':number(record.get('dest_port')),'sid':sid,'severity':number(record.get('severity')),
                    'signature':text(record.get('signature'))})
    return out[:60]


def project_app(raw,now):
    health=raw.get('health');blocks=raw.get('blocks');incidents=raw.get('incidents');flows=raw.get('flows')
    result={'ok':isinstance(health,dict),'blocks_ok':isinstance(blocks,list),'incidents_ok':isinstance(incidents,list),
            'flows_ok':isinstance(flows,list),'edge_connected':bool((health or {}).get('floodlight',{}).get('edge_connected')),
            'blocks':[],'decisions':[],'flows':[]}
    for row in blocks if isinstance(blocks,list) else []:
        if not isinstance(row,dict):continue
        ip=ipv4(row.get('ip'));expires=timestamp(row.get('expires_at'))
        if ip and expires and expires>now:
            result['blocks'].append({'ip':ip,'expires_at':expires,'reason':text(row.get('reason'),220)})
    for row in incidents if isinstance(incidents,list) else []:
        if not isinstance(row,dict):continue
        at=timestamp(row.get('decided_at'));src=ipv4(row.get('src_ip'));dst=ipv4(row.get('dest_ip'))
        if at is None or not -5<=now-at<=900 or not perimeter(src,dst) or row.get('action') not in ('LOG','WATCH','BLOCK'):continue
        ev_at=timestamp(row.get('event_at'));inst_at=timestamp(row.get('installed_at'))
        det_ms=row.get('detection_to_decision_ms')
        if not isinstance(det_ms,(int,float)) and ev_at is not None:det_ms=max(0.0,round((at-ev_at)*1000,1))
        ins_ms=row.get('decision_to_install_ms')
        if not isinstance(ins_ms,(int,float)) and inst_at is not None:ins_ms=max(0.0,round((inst_at-at)*1000,1))
        result['decisions'].append({'id':text(row.get('incident_id'),40),'at':at,'event_at':ev_at,
            'installed_at':inst_at,'src':src,'dst':dst,'ip':ipv4(row.get('external_ip')),
            'action':row['action'],'sid':number(row.get('signature_id')),'severity':number(row.get('severity')),
            'policy_rule':number(row.get('policy_rule')),
            'detect_ms':round(float(det_ms),1) if isinstance(det_ms,(int,float)) else None,
            'install_ms':round(float(ins_ms),1) if isinstance(ins_ms,(int,float)) else None,
            'signature':text(row.get('signature')),'reason':text(row.get('reason'),220),'duration':number(row.get('duration_s')),
            'rules':len(row.get('rules') or []),'errors':bool(row.get('errors'))})
    for row in flows if isinstance(flows,list) else []:
        if not isinstance(row,dict):continue
        match=row.get('match') or {};instructions=row.get('instructions') or {}
        drop=not instructions or set(instructions)=={'none'} or (
            set(instructions)=={'instruction_apply_actions'} and not instructions['instruction_apply_actions'].get('actions','').strip())
        if not drop or number(row.get('priority'))!=32000 or number(row.get('tableId'))!=0:continue
        src=ipv4(match.get('ipv4_src'));dst=ipv4(match.get('ipv4_dst'))
        direction='in' if src and number(match.get('in_port'))==3 else 'out' if dst else None
        lease=number(row.get('hardTimeoutSec'));duration=number(row.get('durationSeconds'))
        if not direction or not lease or duration>=lease:continue
        result['flows'].append({'ip':src if direction=='in' else dst,'direction':direction,
            'packets':number(row.get('packetCount')),'remaining':lease-duration,'priority':32000})
    result['decisions'].sort(key=lambda row:row['at'],reverse=True)
    return result


def ssh_read(host,code):
    command=['ssh.exe','-T','-o','BatchMode=yes','-o','ConnectTimeout=4','-o','StrictHostKeyChecking=yes',
             '-J','ubuntu@10.20.12.231','ubuntu@'+host,'python3 -']
    result=subprocess.run(command,input=code,text=True,encoding='utf-8',capture_output=True,timeout=22,
                          creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if result.returncode or len(result.stdout)>2_000_000:raise RuntimeError('Lectura SSH no disponible')
    data=json.loads(result.stdout)
    if not isinstance(data,dict):raise ValueError('Respuesta no válida')
    return data


class Monitor:
    def __init__(self,reader=ssh_read,interval=4):
        self.reader,self.interval=reader,interval
        self.lock=threading.Lock();self.thread=None;self.last_view=0
        self.cache={'at':0,'suricata_ok':False,'r5':{},'alerts':[]}

    def read(self):
        with self.lock:
            self.last_view=time.monotonic()
            if self.thread is None or not self.thread.is_alive():
                self.thread=threading.Thread(target=self._loop,daemon=True);self.thread.start()
            return copy.deepcopy(self.cache)

    def refresh(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            tasks={'ids':pool.submit(self.reader,'192.168.0.30',IDS_READ),
                   'app':pool.submit(self.reader,'192.168.0.20',APP_READ)}
            data={}
            for key,task in tasks.items():
                try:data[key]=task.result()
                except Exception:data[key]={}
        now=time.time();ids=data['ids'];app=data['app']
        with self.lock:
            alerts={row['id']:row for row in self.cache['alerts'] if -5<=now-row['at']<=900}
            alerts.update({row['id']:row for row in project_alerts(ids,now)})
            self.cache={'at':now,'suricata_ok':ids.get('ok') is True,'r5':project_app(app,now),
                        'alerts':sorted(alerts.values(),key=lambda row:row['at'],reverse=True)[:100]}

    def _loop(self):
        while time.monotonic()-self.last_view<20:
            try:self.refresh()
            except Exception:
                with self.lock:self.cache={'at':time.time(),'suricata_ok':False,'r5':{},'alerts':self.cache['alerts']}
            time.sleep(self.interval)
