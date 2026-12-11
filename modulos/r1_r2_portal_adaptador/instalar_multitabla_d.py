import argparse,json,pathlib,re,subprocess,sys,time,os,importlib
APP=pathlib.Path("/opt/sdn-portal-paso4")
def run(*args,input=None):
    result=subprocess.run(args,input=input,text=True,capture_output=True)
    if result.returncode:raise RuntimeError('Command failed: '+str(args)+' '+result.stderr[-1600:])
    return result.stdout

def sql(text):return run('mysql','--protocol=socket','sdn_g2',input=text)

def revision_schema():
    sql('''CREATE TABLE IF NOT EXISTS policy_revision (id TINYINT UNSIGNED PRIMARY KEY,revision BIGINT UNSIGNED NOT NULL);
        INSERT IGNORE INTO policy_revision VALUES(1,1);''')
    conditions={
        'sessions':"NOT(OLD.revoked_at <=> NEW.revoked_at) OR NOT(OLD.expires_at <=> NEW.expires_at) OR NOT(OLD.role_id <=> NEW.role_id) OR NOT(OLD.terminal_ip <=> NEW.terminal_ip) OR NOT(OLD.terminal_mac <=> NEW.terminal_mac) OR NOT(OLD.switch_dpid <=> NEW.switch_dpid) OR NOT(OLD.in_port <=> NEW.in_port)",
        'role_permissions':'OLD.allowed <> NEW.allowed',
        'users':'OLD.active <> NEW.active OR OLD.role_id <> NEW.role_id',
        'resources':"NOT(OLD.ip_address <=> NEW.ip_address) OR OLD.port <> NEW.port OR OLD.transport <> NEW.transport OR OLD.deployment_state <> NEW.deployment_state",
        'roles':'OLD.code <> NEW.code'}
    for table,condition in conditions.items():
        for event in ('INSERT','UPDATE','DELETE'):
            name='sdn_mt_revision_'+table+'_'+event.lower()
            body=('IF '+condition+' THEN UPDATE policy_revision SET revision=revision+1 WHERE id=1; END IF;' if event=='UPDATE' else 'UPDATE policy_revision SET revision=revision+1 WHERE id=1;')
            sql('DROP TRIGGER IF EXISTS '+name+';\nDELIMITER $$\nCREATE TRIGGER '+name+' AFTER '+event+' ON '+table+' FOR EACH ROW BEGIN '+body+' END$$\nDELIMITER ;\n')
    cfg=json.loads(pathlib.Path('/etc/sdn-portal-paso4/config.json').read_text())
    user=cfg['db_user'];assert re.fullmatch(r'[A-Za-z0-9_]+',user)
    sql("GRANT SELECT ON sdn_g2.policy_revision TO '"+user+"'@'127.0.0.1';")

def overrides():
    sys.path.insert(0,str(APP));import vnrt_avz7_red as legacy
    portal_ip=legacy.HOSTS['app'][3]
    bootstrap=pathlib.Path('/etc/systemd/system/sdn-multitable-bootstrap.service')
    bootstrap.write_text('[Unit]\nDescription=SDN topology D multitable baseline\nAfter=network-online.target mysql.service sdn-rest-tunnel.service\nRequires=sdn-rest-tunnel.service\nBefore=sdn-r1.service sdn-portal.service\n\n[Service]\nType=oneshot\nWorkingDirectory=/opt/sdn-portal-paso4\nExecStart=/usr/bin/python3 /opt/sdn-portal-paso4/vnrt_mt_red.py bootstrap\nRemainAfterExit=yes\nTimeoutStartSec=120\n\n[Install]\nWantedBy=multi-user.target\n')
    content={
      'sdn-r1':'[Unit]\nRequires=sdn-multitable-bootstrap.service\nAfter=sdn-multitable-bootstrap.service\n\n[Service]\nExecStartPre=\nExecStart=\nExecStart=/usr/bin/python3 /opt/sdn-portal-paso4/vnrt_mt_adapter.py\n',
      'sdn-portal':'[Unit]\nAfter=sdn-multitable-bootstrap.service sdn-r1.service\n\n[Service]\nExecStartPre=\nExecStart=\nExecStart=/usr/bin/gunicorn --workers 1 --threads 2 --bind '+portal_ip+':443 --certfile /etc/sdn-portal-paso4/server.crt --keyfile /etc/sdn-portal-paso4/server.key --ssl-version 2 --access-logfile - --error-logfile - --timeout 30 vnrt_mt_portal:app\n'}
    for service,text in content.items():
        folder=pathlib.Path('/etc/systemd/system')/(service+'.service.d');folder.mkdir(exist_ok=True)
        path=folder/'99-multitable-d.conf'
        if path.exists():raise RuntimeError('Existing multitable override must be reviewed')
        path.write_text(text)

def rollback():
    run('systemctl','stop','sdn-portal','sdn-r1')
    sys.path.insert(0,str(APP));import vnrt_mt_red as red
    red.remove([n for n in red.stored_names() if n.startswith((red.P,red.legacy.P))])
    time.sleep(1)
    for service in ['sdn-r1','sdn-portal']:
        path=pathlib.Path('/etc/systemd/system')/(service+'.service.d')/'99-multitable-d.conf'
        if path.exists():path.unlink()
    subprocess.run(['systemctl','disable','--now','sdn-multitable-bootstrap'],capture_output=True)
    path=pathlib.Path('/etc/systemd/system/sdn-multitable-bootstrap.service')
    if path.exists():path.unlink()
    run('systemctl','daemon-reload')
    run('python3',str(APP/'vnrt_avz7_red.py'),'bootstrap')
    run('systemctl','start','sdn-r1','sdn-portal')
    print('ROLLED_BACK_TO_PREVIOUS_TABLE0')

def cutover():
    live=lambda:int(sql('SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6);').splitlines()[-1])
    if live():raise RuntimeError('Live sessions detected before change')
    run('systemctl','stop','sdn-portal','sdn-r1')
    if live():
        run('systemctl','start','sdn-r1','sdn-portal')
        raise RuntimeError('A session appeared before stop; original services restored without changing rules')
    sys.path.insert(0,str(APP));import vnrt_mt_red as red
    try:
        revision_schema()
        overrides()
        run('systemctl','daemon-reload')
        run('systemctl','enable','sdn-multitable-bootstrap')
        run('systemctl','start','sdn-multitable-bootstrap')
        run('python3',str(APP/'vnrt_mt_red.py'),'verify')
        run('systemctl','start','sdn-r1','sdn-portal')
        # Type=simple reports process start before the Python policy socket is
        # ready. Wait on the protocol itself rather than an arbitrary sleep.
        import vnrt_r1_paso5 as r1
        ready_until=time.monotonic()+30
        while True:
            try:
                status=r1.sync_request()
                if status.get('ok'):break
            except (FileNotFoundError,ConnectionRefusedError,RuntimeError):
                if time.monotonic()>ready_until:raise
                time.sleep(.5)
        state=run('systemctl','is-active','sdn-r1','sdn-portal','sdn-rest-tunnel')
        if state.split()!=['active']*3:raise RuntimeError('Services not active')
        if not status.get('ok'):raise RuntimeError('Adapter verification failed')
        run('python3',str(APP/'vnrt_mt_red.py'),'verify')
        print(json.dumps({'status':'MULTITABLE_D_CUTOVER_VERIFIED','adapter':status}))
    except Exception:
        rollback();raise

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['cutover','rollback']);a=parser.parse_args()
    globals()[a.action]()
