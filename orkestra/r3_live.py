"""Read-only projection of the R3 sensor, decision ledger and switch tables."""
from concurrent.futures import ThreadPoolExecutor
import copy
import threading
import time

from r5_live import ssh_read

IDS_READ = r"""
import ipaddress
import json
import os
import stat
import subprocess
import time
from datetime import datetime

path = '/var/log/suricata-p03/eve.json'
internal = ipaddress.IPv4Network('192.168.10.0/24')
# Exclude ordinary SYN and echo observations from the alert list.
signatures = {1103010, 1103011, 1103012, 1103013}
observations = {1103001, 1103002}
out = {'log_ok': False, 'sensor_up': False, 'collector_up': False, 'alerts': [], 'observations': []}
try:
    services = subprocess.run(['systemctl', 'is-active', 'sdn-p03-ids', 'sdn-p03-collector'],
                              capture_output=True, text=True, timeout=2).stdout.splitlines()
    out['sensor_up'] = len(services) >= 1 and services[0] == 'active'
    out['collector_up'] = len(services) >= 2 and services[1] == 'active'
except (OSError, subprocess.TimeoutExpired):
    pass
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError()
        limit = 8 * 1024 * 1024
        offset = max(0, info.st_size - limit)
        stream.seek(offset)
        lines = stream.read(limit).splitlines()
    now = time.time()
    for line in reversed(lines[bool(offset):]):
        try:
            event = json.loads(line)
            if event.get('event_type') != 'alert':
                continue
            sid = event['alert'].get('signature_id')
            if type(sid) is not int or sid not in signatures | observations:
                continue
            at = datetime.fromisoformat(event['timestamp']).timestamp()
            src = ipaddress.IPv4Address(event['src_ip'])
            dst = ipaddress.IPv4Address(event['dest_ip'])
            if src not in internal or dst not in internal or not -5 <= now - at <= 900:
                continue
        except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
            continue
        row = {'sid': sid, 'at': at, 'src': str(src), 'dst': str(dst)}
        if sid in signatures and len(out['alerts']) < 20:
            out['alerts'].append(row)
        elif sid in observations and len(out['observations']) < 3000:
            out['observations'].append(row)
    out['log_ok'] = True
except (OSError, ValueError):
    pass
out['sampled_at'] = time.time()
print(json.dumps(out, allow_nan=False))
"""

APP_READ = r"""
import ipaddress
import json
import re
import sqlite3
import subprocess
import sys
import time
from datetime import datetime

sys.dont_write_bytecode = True
sys.path.insert(0, '/opt/sdn-p03')
from floodlight import LocalHTTP, IntegrationError, matches_drop, number

switches = {'00:00:00:00:00:00:00:02': 'sw2', '00:00:00:00:00:00:00:03': 'sw3'}
out = {'ledger_ok': False, 'receiver_up': False, 'switches': {}, 'decisions': []}
now = time.time()

try:
    with open('/etc/sdn-p03/receiver.json') as stream:
        policy = json.load(stream).get('r3', {})
    out['policy'] = {key: policy[key] for key in ('mode', 'host_threshold', 'window_s') if key in policy}
except (OSError, ValueError, TypeError, AttributeError):
    out['policy'] = {}

def stamp(value):
    return datetime.fromisoformat(value).timestamp() if value else None

def read_ip(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except (ValueError, TypeError):
        return None

def code(value):
    return value if isinstance(value, str) and re.fullmatch(r'[a-z0-9_-]{1,90}', value) else ''

def parse(verdict, rule, installed, retired):
    timestamp = stamp(verdict['t_decision'])
    if timestamp is None or timestamp > now + 5:
        return
    switch = switches.get(verdict.get('switch'))
    src, dst = read_ip(verdict.get('src_ip')), read_ip(verdict.get('dst_ip'))
    mac = verdict.get('src_mac') or ''
    if not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', mac):
        mac = None
    action = verdict.get('accion')
    if action not in ('sin_bloqueo', 'bloqueo_verificado', 'error_mitigacion'):
        return
    expiry = stamp(verdict.get('vence_en'))
    signature = code(verdict['amenaza'])
    identity = code(verdict['id_decision'])
    if not signature or not identity:
        return
    decision = {
        'id': identity, 'incident': code(verdict.get('id_incidente')),
        'kind': signature, 'at': timestamp, 'first': stamp(verdict.get('t_primer_evento')),
        'alert': stamp(verdict.get('t_alerta')), 'verified': stamp(verdict.get('t_regla_verificada')),
        'expires': expiry, 'src': src, 'dst': dst, 'mac': mac, 'switch': switch,
        'port': verdict.get('puerto') if type(verdict.get('puerto')) is int else None,
        'action': action, 'reason': code(verdict.get('motivo')),
        'flow': 'unknown' if action != 'sin_bloqueo' else 'none',
    }
    if (switch and isinstance(rule, dict) and rule.get('name') == verdict.get('nombre_regla')
            and rule.get('switch') == verdict.get('switch') and rule.get('actions') == ''):
        flows = out['switches'].get(switch)
        if flows is not None:
            seen = [row for row in flows if matches_drop(rule, row)]
            if (installed and len(seen) == 1 and not retired and expiry and expiry > now):
                flow = seen[0]
                remaining = number(flow['hardTimeoutSec']) - number(flow['durationSeconds'])
                if remaining > 0:
                    decision['flow'] = 'active'
                    decision['ends'] = min(expiry, now + remaining)
                    decision['packets'] = number(flow['packetCount'])
            elif installed and not seen and (retired or (expiry and now >= expiry)):
                decision['flow'] = 'removed'
    return decision

try:
    out['receiver_up'] = subprocess.run(['systemctl', 'is-active', '--quiet', 'sdn-p03-events'],
                                       timeout=2).returncode == 0
except (OSError, subprocess.TimeoutExpired):
    pass
for dpid, name in switches.items():
    try:
        data = LocalHTTP(timeout=3)('/wm/core/switch/'+dpid+'/flow/json')
        if isinstance(data, dict):
            data = data.get('flows', data.get(dpid))
            if isinstance(data, dict):
                data = data.get('flows')
        if isinstance(data, list) and all(isinstance(row, dict) and 'match' in row and 'priority' in row for row in data):
            out['switches'][name] = data
    except (OSError, ValueError, TypeError, IntegrationError):
        pass
now = time.time()
try:
    url = 'file:/var/lib/sdn-p03/receiver/r3/r3.sqlite?mode=ro'
    with sqlite3.connect(url, uri=True, timeout=1) as db:
        rows = db.execute('SELECT verdict,rule,installed,retired FROM decisions ORDER BY rowid DESC LIMIT 150')
        for verdict, rule, installed, retired in rows:
            try:
                decision = parse(json.loads(verdict), json.loads(rule) if rule else None, installed, retired)
            except (ValueError, TypeError, AttributeError, KeyError, OverflowError, IntegrationError):
                continue
            if decision:
                out['decisions'].append(decision)
    out['ledger_ok'] = True
except (OSError, sqlite3.Error):
    pass
out['switches'] = sorted(out['switches'])
out['sampled_at'] = time.time()
print(json.dumps(out, allow_nan=False))
"""


class Monitor:
    """Refresh only while the presenter is requesting R3 readings."""

    def __init__(self, reader=ssh_read, interval=5):
        self.reader = reader
        self.interval = interval
        self.lock = threading.Lock()
        self.worker = None
        self.last_view = 0
        self.cache = {"at": 0, "sensor": {}, "app": {}}

    def read(self):
        with self.lock:
            self.last_view = time.monotonic()
            if self.worker is None:
                self.worker = threading.Thread(target=self._run, daemon=True)
                self.worker.start()
            return copy.deepcopy(self.cache)

    def refresh(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            queries = {
                "sensor": pool.submit(self.reader, "192.168.0.30", IDS_READ),
                "app": pool.submit(self.reader, "192.168.0.20", APP_READ),
            }
            snapshot = {}
            for source, query in queries.items():
                try:
                    snapshot[source] = query.result()
                except Exception:
                    snapshot[source] = {}
        with self.lock:
            self.cache = {"at": time.time(), **snapshot}

    def _run(self):
        while True:
            self.refresh()
            time.sleep(self.interval)
            with self.lock:
                if time.monotonic() - self.last_view >= 20:
                    self.worker = None
                    return
