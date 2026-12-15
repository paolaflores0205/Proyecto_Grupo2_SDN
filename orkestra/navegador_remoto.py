"""Transporte SSH para los cuatro servicios fijos del campus."""
from __future__ import annotations

import html
import inspect
import json
import secrets
import shlex
import subprocess
from urllib.parse import urljoin, urlsplit
from html.parser import HTMLParser
from pathlib import Path
from reservas_host import HostReservation, HostBusy, LeaseLost
from r4_probe import bounded_https, probe_result

HOSTS = {"h1": "192.168.0.21", "h2": "192.168.0.22", "h3": "192.168.0.23"}
TARGETS = {"portal": "https://192.168.10.10/", "lms": "https://192.168.10.101/",
           "notas": "https://192.168.10.102/", "administracion": "https://192.168.10.102:8443/"}


def campus_action(url, base, form=False):
    """Traduce enlaces concretos a operaciones, nunca a una URL libre."""
    try:
        parsed = urlsplit(urljoin(base, url))
        origin = (parsed.hostname, parsed.port or 443)
    except ValueError:
        return None
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    if origin == ("192.168.10.10", 443):
        if form:
            return {"/login": "login", "/logout": "logout"}.get(parsed.path)
        return "portal" if parsed.path in ("/", "/panel") else None
    if not form and parsed.path == "/":
        for key, target in TARGETS.items():
            candidate = urlsplit(target)
            if origin == (candidate.hostname, candidate.port or 443):
                return key
    return None


class StaticPage(HTMLParser):
    """Conserva controles locales y anota sólo enlaces/formularios conocidos."""
    tags = set("div span p h1 h2 h3 h4 strong b em i small main section article header footer nav aside ul ol li table thead tbody tr th td code pre br hr style title label a details summary button form input".split())
    blocked = {"script", "iframe", "object", "svg", "template", "textarea", "select"}

    def __init__(self, base=TARGETS["portal"]):
        super().__init__(convert_charrefs=True)
        self.parts, self.skip = [], []
        self.base, self.in_style, self.form = base, False, None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if self.skip:
            if tag in self.blocked:
                self.skip.append(tag)
            return
        if tag in self.blocked:
            self.skip.append(tag)
        elif tag in self.tags:
            allowed = {k: v for k, v in attrs.items() if k in ("class", "id", "colspan", "rowspan", "for", "role", "aria-label")}
            if tag == "form":
                action = campus_action(attrs.get("action", ""), self.base, form=True)
                if attrs.get("method", "get").lower() != "post" or not action:
                    self.skip.append(tag)
                    return
                self.form = action
                allowed["data-ork-action"] = action
                allowed["autocomplete"] = "off"
            elif tag == "a":
                target = campus_action(attrs["href"], self.base) if "href" in attrs else None
                if target:
                    allowed.update({"href": "#orkestra-" + target, "data-ork-target": target})
            elif tag == "input":
                kind = attrs.get("type", "text").lower()
                name = attrs.get("name", "")
                if kind not in ("radio", "checkbox") and not (
                        self.form == "login" and name in ("username", "password") and kind in ("text", "password")):
                    return
                allowed.update({"type": kind, "name": name})
                if kind in ("radio", "checkbox"):
                    if "checked" in attrs: allowed["checked"] = ""
                    allowed["value"] = attrs.get("value", "on")
                else:
                    allowed.update({"autocomplete": "off", "required": "",
                                    "maxlength": "256" if name == "password" else "64"})
            elif tag == "button":
                allowed["type"] = "submit" if self.form else "button"
            if tag in ("button", "input") and "disabled" in attrs:
                allowed["disabled"] = ""
            safe = "".join(f' {k}="{html.escape(v or "", quote=True)}"' for k, v in allowed.items())
            self.parts.append(f"<{tag}{safe}>")
            if tag == "style": self.in_style = True

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in ("input", "br", "hr", "meta", "link", "img"):
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if self.skip:
            if tag == self.skip[-1]:
                self.skip.pop()
        elif tag in self.tags:
            self.parts.append(f"</{tag}>")
            if tag == "style": self.in_style = False
            if tag == "form": self.form = None

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data.replace("<", "\\3c ") if self.in_style else html.escape(data))


def static_page(body, css="", target="portal", bridge_key=None):
    parser = StaticPage(TARGETS[target])
    parser.feed(body[:180_000])
    css = css[:100_000].replace("<", "\\3c ")
    bridge, scripts = "", "'none'"
    if bridge_key:
        if len(bridge_key) != 32 or any(c not in "0123456789abcdef" for c in bridge_key):
            raise ValueError("bridge key")
        source = Path(__file__).with_name("navegador_bridge.js").read_text(encoding="utf-8")
        bridge = f'<script nonce="{bridge_key}" data-channel="{bridge_key}">{source}</script>'
        scripts = f"'nonce-{bridge_key}'"
    return ('<!doctype html><html lang="es"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
            'style-src \'unsafe-inline\'; script-src ' + scripts + '; form-action \'none\'; base-uri \'none\'">'
            '<style>body{font:16px system-ui;color:#142538;background:white;padding:12px;overflow-wrap:anywhere}'
            'table{max-width:100%}a{color:inherit;cursor:pointer}' + css + '</style></head><body>'
            + "".join(parser.parts) + bridge + '</body></html>')


# Executed by python3 on the selected host. All input arrives through stdin.
# HTTPS is bound to the host's data IP; redirects stay within the fixed service.
WORKER = r'''
import functools, http.client, http.cookiejar, json, math, os, re, ssl, stat, sys, time
import urllib.error, urllib.parse, urllib.request
from pathlib import Path
from html.parser import HTMLParser
import fcntl

__HOST_RESERVATION__
__R4_HTTPS__

os.umask(0o077)
r = json.load(sys.stdin)
data = {"h1":"192.168.10.1", "h2":"192.168.10.2", "h3":"192.168.10.3"}[r["host"]]
portal, lms = "https://192.168.10.10", "https://192.168.10.101"
targets = __TARGETS__
directory = Path("/tmp") / ("orkestra-mobile-" + str(os.getuid()))
directory.mkdir(mode=0o700, exist_ok=True)
s = directory.lstat()
if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o700:
    raise ValueError("private directory")
lock = open(directory / "lock", "a")
fcntl.flock(lock, fcntl.LOCK_EX)
cookie_path = directory / "cookies.txt"
owner_path = directory / "owner"
reservation = HostReservation(directory)

class BoundHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        connection = functools.partial(http.client.HTTPSConnection, source_address=(data, 0))
        return self.do_open(connection, req, context=ssl._create_unverified_context())

class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        allowed = ("/", "/panel", "/login", "/logout") if old.hostname == "192.168.10.10" else ("/",)
        if (new.scheme != "https" or new.netloc != old.netloc or new.path not in allowed
                or new.query or new.fragment or new.username):
            raise ValueError("redirect outside service")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

class Fields(HTMLParser):
    def __init__(self, body):
        super().__init__(); self.csrf = ""; self.login = False; self.feed(body)
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input":
            if a.get("name") == "csrf": self.csrf = a.get("value", "")
            if a.get("name") == "username": self.login = True

jar = http.cookiejar.MozillaCookieJar(str(cookie_path))
def load(path):
    jar.clear()
    if path.exists(): jar.load(str(path), ignore_discard=True, ignore_expires=True)
def save():
    jar.save(str(cookie_path), ignore_discard=True, ignore_expires=True)
    os.chmod(cookie_path, 0o600)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), BoundHTTPS(), Redirect(),
                                    urllib.request.HTTPCookieProcessor(jar))
def request(url, form=None, timeout=5):
    body = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=body, headers={"User-Agent":"Orkestra-Mobile/1.0"})
    try: response = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e: response = e
    with response:
        raw = response.read(180_001)
        if len(raw) > 180_000: raise ValueError("response too large")
        return response.code, raw.decode("utf-8", "replace")

def baseline():
    # Verify every protected resource, including roles without LMS permission.
    for key, url in targets.items():
        if key == "portal": continue
        try: request(url, timeout=2)
        except (urllib.error.URLError, OSError): continue
        raise ValueError("resource still reachable without session")

def logout():
    code, body = request(portal + "/")
    if code != 200: raise ValueError("portal unavailable")
    fields = Fields(body)
    # Preserve the cookie until both logout and the resulting login page succeed.
    if not fields.csrf: raise ValueError("missing csrf")
    code, body = request(portal + "/logout", {"csrf":fields.csrf})
    if code != 200 or not Fields(body).login: raise ValueError("logout unconfirmed")

operation = r["op"]
if operation not in ("prepare", "fetch", "login", "logout", "release", "touch", "desktop_claim", "r4_probe"): raise ValueError("operation")
if not re.fullmatch("[0-9a-f]{32}", r["lease"]): raise ValueError("lease")
if operation == "release":
    if not reservation.owned_by(r["lease"]):
        # A delayed cleanup from another laptop must not log out a new owner.
        print(json.dumps({"clean":True, "stale":True})); sys.exit()
    if reservation.read()["kind"] == "desktop":
        reservation.release(r["lease"])
        print(json.dumps({"clean":True})); sys.exit()
if operation in ("prepare", "desktop_claim"):
    claimed = reservation.claim(r["lease"], "desktop" if operation == "desktop_claim" else "mobile")
    if claimed == "busy":
        print(json.dumps({"error":"host_busy"})); sys.exit()
    if claimed == "ready" or (operation == "desktop_claim" and not cookie_path.exists()):
        reservation.ready(r["lease"])
        print(json.dumps({"clean":True})); sys.exit()
    # Recover our own cookie after a previous runner stopped unexpectedly.
    for old in (cookie_path, Path("/tmp/ork_cj_" + r["host"] + ".txt")):
        if old.exists():
            load(old); logout(); old.unlink()
    jar.clear()
    code, body = request(portal + "/")
    if code != 200 or not Fields(body).login: raise ValueError("portal unavailable")
    baseline()
    save()
    reservation.ready(r["lease"])
    print(json.dumps({"clean":True})); sys.exit()
if operation != "release" and not reservation.renew(r["lease"]):
    print(json.dumps({"error":"lease_lost"})); sys.exit()
if operation == "touch":
    print(json.dumps({"touched":True})); sys.exit()
if operation == "release":
    legacy = Path("/tmp/ork_cj_" + r["host"] + ".txt")
    if legacy.exists():
        load(legacy); logout(); legacy.unlink()
load(cookie_path)
if operation == "r4_probe":
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs): return None
    probe = urllib.request.build_opener(urllib.request.ProxyHandler({}), BoundHTTPS(), NoRedirect(),
                                       urllib.request.HTTPCookieProcessor(jar))
    result = bounded_https(probe, r.get("target"), r.get("profile"))
    print(json.dumps(result)); sys.exit()
started = time.monotonic()
if operation in ("logout", "release"):
    logout()
    baseline()
    if operation == "release":
        cookie_path.unlink(missing_ok=True); reservation.release(r["lease"])
        print(json.dumps({"clean":True})); sys.exit()
    save()
if operation == "login":
    target = "portal"
    code, body = request(portal + "/")
    fields = Fields(body)
    if code != 200 or not fields.csrf: raise ValueError("missing csrf")
    code, body = request(portal + "/login", {"csrf":fields.csrf,
                         "username":r["username"], "password":r["password"]})
else:
    target = r.get("target", "portal")
    if target not in targets: raise ValueError("target")
    try: code, body = request(targets[target])
    except (urllib.error.URLError, OSError):
        if operation != "fetch": raise
        code, body = 0, "<h1>No se recibió respuesta</h1><p>El servicio puede estar restringido por tu rol o no estar disponible. Comprueba tu sesión y la conexión con el laboratorio.</p>"
save()
css = ""
if target == "portal":
    try:
        c, content = request(portal + "/static/portal.css")
        if c == 200: css = content
    except Exception: pass
print(json.dumps({"http_code":code, "body":body, "css":css, "target":target,
                  "latency_ms":round((time.monotonic()-started)*1000)}))
'''.replace("__TARGETS__", repr(TARGETS)).replace("__HOST_RESERVATION__", inspect.getsource(HostReservation)).replace("__R4_HTTPS__", inspect.getsource(bounded_https))


class SSHBrowser:
    def __call__(self, host, lease, operation, **fields):
        if host not in HOSTS:
            raise ValueError("host")
        command = ["ssh.exe", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
                   "-o", "StrictHostKeyChecking=accept-new", "-J", "ubuntu@10.20.12.231",
                   "ubuntu@" + HOSTS[host], "python3 -c " + shlex.quote(WORKER)]
        request = {"host": host, "lease": lease, "op": operation, **fields}
        result = subprocess.run(command, input=json.dumps(request).encode(), capture_output=True,
                                timeout=40, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode:
            raise OSError("No se pudo completar la conexión al laboratorio.")
        data = json.loads(result.stdout)
        if data.get("error") == "host_busy":
            raise HostBusy("Este equipo está reservado en otra laptop.")
        if data.get("error") == "lease_lost":
            raise LeaseLost("La reserva venció o ya no pertenece a este turno.")
        if operation == "touch":
            if data.get("touched") is not True:
                raise OSError("No se confirmó la actividad del turno.")
            return data
        if operation in ("prepare", "release", "desktop_claim"):
            if data.get("clean") is not True:
                raise OSError("No se confirmó el cierre de sesión.")
            return data
        if operation == "r4_probe":
            return probe_result(data, fields["profile"])
        code = int(data["http_code"])
        target = data.get("target", fields.get("target", "portal"))
        bridge_key = secrets.token_hex(16)
        return {"http_code": code, "latency_ms": int(data["latency_ms"]), "target": target,
                "bridge_key": bridge_key,
                "html": static_page(data["body"], data.get("css", ""), target, bridge_key),
                "message": "Página recibida del laboratorio." if code == 200 else f"El servicio respondió HTTP {code}."}
