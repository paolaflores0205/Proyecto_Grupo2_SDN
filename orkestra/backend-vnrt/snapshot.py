import json, os, subprocess, time
from pathlib import Path
from datetime import datetime

sql = """START TRANSACTION READ ONLY;
SELECT COUNT(*) FROM sessions WHERE session_state='ACTIVE' AND enforcement_state='VERIFIED' AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP();
SELECT COUNT(CASE WHEN outcome='valid_r1' THEN 1 END), COUNT(CASE WHEN outcome='invalid' THEN 1 END) FROM auth_events;
SELECT r.code,s.code,p.allowed FROM role_permissions p JOIN roles r ON r.id=p.role_id JOIN resources s ON s.id=p.resource_id WHERE r.code IN ('estudiante','docente','administrativo','visitante') AND s.code IN ('lms','notas','administracion');
SELECT 'event', FLOOR(UNIX_TIMESTAMP(occurred_at)), RIGHT(terminal_ip,1), outcome FROM auth_events WHERE terminal_ip IN ('192.168.10.1','192.168.10.2','192.168.10.3') AND outcome IN ('valid_r1','logout_r1','invalid','r1_failed') ORDER BY id DESC LIMIT 10;
SELECT 'seat',RIGHT(terminal_ip,1),r.code FROM sessions s JOIN roles r ON r.id=s.role_id WHERE terminal_ip IN ('192.168.10.1','192.168.10.2','192.168.10.3') AND session_state='ACTIVE' AND enforcement_state='VERIFIED' AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP();
COMMIT;"""
out = dict(at=int(time.time()), auth=None, policy=None, risk=None)
try:
    rows = subprocess.check_output(['/usr/bin/mysql','--no-defaults','--protocol=socket','-NB','sdn_g2'],input=sql,text=True,timeout=3).splitlines()
    ok, bad = map(int, rows[1].split())
    out['auth'] = [int(rows[0]),ok,bad]
    perms = dict((k,{}) for k in ('estudiante','docente','administrativo','visitante'))
    events, seats = [], {}
    for row in rows[2:]:
        fields=row.split()
        if fields[0]=='event':
            _,ts,h,kind=fields
            events.append([int(ts),int(h),('valid_r1','logout_r1','invalid','r1_failed').index(kind)])
            continue
        if fields[0]=='seat':
            _,h,role=fields
            if role in perms:seats[int(h)]=role
            continue
        role, name, allowed = row.split()
        if name not in ('lms','notas','administracion') or allowed not in ('0','1'):raise ValueError
        perms[role][name] = allowed=='1'
    if all(len(v)==3 for v in perms.values()):out.update(policy=perms,events=events,seats=seats)
except Exception:
    print('Consulta de campus no disponible')
try:
    fd=os.open('/var/lib/sdn-r4/state.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f: data=json.loads(f.read(1048576))
    ts=datetime.fromisoformat(data['ts_utc']).timestamp()
    servers=list(data['servers'].values())
    if -5 <= time.time()-ts <= 30 and servers:
        score=max(int(s['risk_score']) for s in servers)
        action=max(('NONE','METER','DROP').index(s['recommended_action']) for s in servers)
        if 0<=score<=100:
            out['risk']=[score,action,len(data['active_drops']),round(sum(float(s['tx_mbps']) for s in servers),2)]
            out['services']={h:[int(v['risk_score']),round(float(v['tx_mbps']),3),int(v['tx_pps'])] for h,v in data['servers'].items() if h in ('h4','h5')}
            out['defense']=[[v['client'],v['server'],v['mitigation_type'],int(v['remaining_s'])] for v in data['active_drops'] if v['client'] in ('h1','h2','h3') and v['server'] in ('h4','h5') and v['mitigation_type'] in ('meter','drop')]
except Exception:
    print('Muestra R4 no disponible')

def stamp(value):
    return int(datetime.fromisoformat(value).timestamp())

def incidents(section):
    # A bounded tail, with fixed labels only. No IPs, signatures or usernames.
    names={'192.168.10.'+str(i):n for i,n in zip((1,2,3,102,101,10),('h1','h2','h3','h4','h5','app'))}
    with open('/tmp/expo-'+section+'.jsonl','rb') as f:
        size=os.fstat(f.fileno()).st_size
        f.seek(max(0,size-262144))
        lines=f.read(262144).splitlines()
    rows=[]
    for line in reversed(lines):
        try:
            e=json.loads(line)
            if section=='r3':
                kind=('escaneo_puertos','barrido_hosts','ataque_coordinado').index(e['amenaza'])
                action=('sin_bloqueo','bloqueo_verificado','error_mitigacion').index(e['accion'])
                t=stamp(e['t_decision'])
                seconds=max(0,stamp(e['vence_en'])-t) if e.get('vence_en') else 0
                sw=int(e['switch'][-2:],16) if e.get('switch') else 0
                rows.append([t,kind,action,names.get(e.get('src_ip')),names.get(e.get('dst_ip')),sw,seconds])
            else:
                t=stamp(e['decided_at'])
                action=('LOG','WATCH','BLOCK').index(e['action'])
                rows.append([t,int(e['policy_rule']),action,int(e.get('duration_s') or 0),
                             bool(e.get('installed_at')),bool(e.get('errors')),len(e.get('rules') or [])])
        except (KeyError,TypeError,ValueError,AttributeError,OverflowError):continue
        if len(rows)>=60:break
    if lines and not rows:raise ValueError
    return rows

for section in ('r3','r5'):
    try:out[section]=incidents(section)
    except (OSError,ValueError):out[section]=None
dest=Path('/run/orkestra-live/sample.tmp')
dest.write_text(json.dumps(out,allow_nan=False))
dest.chmod(0o644)
dest.replace(dest.with_name('sample.json'))
