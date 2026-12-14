"""WSGI overlay: native exterior login; existing internal portal stays delegated."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets

from flask import redirect, render_template, render_template_string, request, session
import vnrt_mt_portal  # applies the existing internal portal integrations
import vnrt_portal_paso5 as portal
from access import LoginGuard, MySQLFailureStore, MySQLUserStore, validate_credentials
from exterior_core import Backend, configuration, SERVICES

app=vnrt_mt_portal.app
cfg=configuration()
backend=Backend()
original={name:app.view_functions[name] for name in ('index','login','panel','logout')}
TEMPLATE=Path(__file__).with_name('panel_exterior.html').read_text(encoding='utf-8')


def exterior():return request.remote_addr==cfg['external_ip']


def identity():
    sid=session.get('expo_sid')
    if not sid:return None
    with portal.db() as conn,conn.cursor() as cur:
        cur.execute('''SELECT s.*,u.username,u.display_name,r.label AS role_label,r.code AS role_code
          FROM expo_external_sessions s JOIN users u ON u.id=s.user_id JOIN roles r ON r.id=u.role_id
          WHERE s.token_hash=%s AND s.terminal_ip=%s AND s.revoked_at IS NULL
          AND s.expires_at>UTC_TIMESTAMP(6) AND u.active=TRUE AND s.role_id=u.role_id''',
          (portal.token_hash(sid),request.remote_addr))
        return cur.fetchone()


def index():
    if not exterior():return original['index']()
    return redirect('/panel') if identity() else render_template('login.html',csrf=portal.csrf(),error=None)


def login():
    if not exterior():return original['login']()
    raw=request.form.get('username','');password=request.form.get('password','')
    now=datetime.now(timezone.utc);username=raw.strip().lower()
    with portal.db() as conn,conn.cursor() as cur:
        store=MySQLFailureStore(cur);locks=store.acquire_locks(username,request.remote_addr,timeout=5)
        try:
            guard=LoginGuard(max_failures=portal.LOCKOUT_MAX_FAILURES,
                             window=timedelta(seconds=portal.LOCKOUT_WINDOW_SECONDS),store=store)
            if guard.is_locked(now,username=username or None,terminal_ip=request.remote_addr):
                return render_template('login.html',csrf=portal.csrf(),error='Demasiados intentos fallidos. Espera 15 minutos.'),429
            result=validate_credentials(MySQLUserStore(cur),raw,password)
            if not result.ok:
                guard.register_failed_attempt(username,request.remote_addr,now)
                return render_template('login.html',csrf=portal.csrf(),error='Usuario o contraseña inválidos.'),401
            try:backend.binding(cfg)
            except RuntimeError:
                return render_template('login.html',csrf=portal.csrf(),error='No se pudo verificar la entrada exterior por sw5.'),503
            sid=secrets.token_urlsafe(32)
            cur.execute("UPDATE expo_external_sessions SET revoked_at=UTC_TIMESTAMP(6),state='REVOKED' WHERE terminal_ip=%s AND revoked_at IS NULL",(request.remote_addr,))
            cur.execute('''INSERT INTO expo_external_sessions(token_hash,user_id,role_id,terminal_ip,created_at,expires_at,state)
              VALUES(%s,%s,%s,%s,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL 15 MINUTE,'PENDING')''',
              (portal.token_hash(sid),result.user_id,result.role_id,request.remote_addr))
        finally:store.release_locks(locks)
    try:backend.sync(cfg)
    except Exception:
        with portal.db() as conn,conn.cursor() as cur:
            cur.execute("UPDATE expo_external_sessions SET revoked_at=UTC_TIMESTAMP(6),state='REVOKED' WHERE token_hash=%s",(portal.token_hash(sid),))
        return render_template('login.html',csrf=portal.csrf(),error='No se confirmó la autorización de red. Vuelve a intentarlo.'),503
    with portal.db() as conn,conn.cursor() as cur:portal.audit(cur,username,'valid_r1')
    session.clear();session.permanent=True
    session['expo_sid']=sid;session['csrf']=secrets.token_urlsafe(32)
    return redirect('/panel',code=303)


def panel():
    if not exterior():return original['panel']()
    user=identity()
    if not user:return redirect('/')
    try:backend.sync(cfg)
    except Exception:return 'No se pudo verificar la autorización exterior. Recarga el Portal.',503
    user=identity()
    if not user:return redirect('/')
    states=json.loads(user['resources_json'] or '{}')
    resources=[{'name':name,'allowed':states.get(code)=='active',
                'url':'https://'+cfg['hotspot_ip']+':'+str(cfg['public_ports'][code])+'/'}
               for code,name in [('lms','Aula Virtual / LMS'),('notas','Registro de Notas'),('administracion','Sistema administrativo')]]
    return render_template_string(TEMPLATE,user=user,resources=resources,csrf=portal.csrf())


def logout():
    if not exterior():return original['logout']()
    user=identity()
    sid=session.get('expo_sid')
    if sid:
        with portal.db() as conn,conn.cursor() as cur:
            cur.execute("UPDATE expo_external_sessions SET revoked_at=UTC_TIMESTAMP(6),state='REVOKED' WHERE token_hash=%s AND terminal_ip=%s",(portal.token_hash(sid),request.remote_addr))
            if user:portal.audit(cur,user['username'],'logout_r1')
    try:backend.sync(cfg)
    except Exception:return 'El cierre está pendiente de verificar. Recarga el Portal; los permisos de red tienen una vigencia máxima de 30 segundos.',503
    session.clear()
    return redirect('/',code=303)


app.view_functions.update(index=index,login=login,panel=panel,logout=logout)
