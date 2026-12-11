"""Lee EVE real, conserva el evento y lo entrega por mTLS al receptor."""
import http.client
import json
import os
import ssl
import sys
import time
from pathlib import Path
from datetime import datetime, timezone

def r3_observation(eve, signatures):
    alert = eve.get("alert")
    sid = alert.get("signature_id") if isinstance(alert, dict) else None
    if eve.get("event_type") != "alert" or type(sid) is not int or sid not in signatures:
        return None
    fields = ("timestamp", "event_type", "in_iface", "src_ip", "dest_ip", "dest_port", "proto", "ether")
    return {**{key: eve[key] for key in fields if key in eve}, "alert": {"signature_id": sid}}


def main(config='/etc/sdn-p03/collector.json'):
    c = json.loads(Path(config).read_text())
    ctx = ssl.create_default_context(cafile=c['ca']);ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(c['cert'], c['key'])
    state = Path(c['state']);state.mkdir(parents=True, exist_ok=True)
    checkpoint = state/'cursor.json'
    cursor = json.loads(checkpoint.read_text()) if checkpoint.exists() else None
    def log(obj):
        with (state/'deliveries.jsonl').open('a') as f:f.write(json.dumps(obj, default=str)+'\n')

    def save_cursor():
        temporary = checkpoint.with_suffix(".tmp")
        temporary.write_text(json.dumps(cursor), encoding="utf-8")
        temporary.replace(checkpoint)

    def deliver(route, message, tag):
        for _ in range(3):
            connection = http.client.HTTPSConnection('192.168.0.20', 9443, context=ctx, timeout=15)
            try:
                connection.request('POST', route, json.dumps(message), {'Content-Type': 'application/json'})
                response = connection.getresponse()
                body = response.read(131073)
                log({'at': datetime.now(timezone.utc).isoformat(), **tag,
                     'http_status': response.status, 'response': body.decode(errors='replace')})
                if response.status in (200, 400):
                    return True
            except (OSError, http.client.HTTPException) as exc:
                log({'at': datetime.now(timezone.utc).isoformat(), **tag, 'error': type(exc).__name__})
            finally:
                connection.close()
            time.sleep(.5)
        return False

    while True:
        path = Path(c['eve'])
        try:
            stream = path.open("rb")
        except FileNotFoundError:
            time.sleep(.25);continue
        entries = []
        with stream as f:
            stat = os.fstat(f.fileno())
            if cursor is None:
                cursor = {'inode': stat.st_ino, 'offset': stat.st_size}
                save_cursor()
            elif cursor['inode'] != stat.st_ino or cursor['offset'] > stat.st_size:
                cursor = {'inode': stat.st_ino, 'offset': 0}
            end = cursor['offset']
            f.seek(end)
            for _ in range(64):
                line = f.readline()
                if not line.endswith(b'\n'):
                    break
                end = f.tell()
                try:
                    eve = json.loads(line)
                    if isinstance(eve, dict):
                        entries.append(eve)
                except ValueError:
                    log({'error': 'JSONDecodeError', 'operation': 'read'})
        if end == cursor['offset']:
            time.sleep(.1);continue
        current = json.loads(Path(config).read_text(encoding="utf-8"))
        general_ids = set(current.get('r3', {}).get('signature_ids', ()))
        observations = []
        delivered = True
        for eve in entries:
            if not delivered:
                break
            observed = r3_observation(eve, general_ids)
            if observed is not None:
                observations.append(observed)
            for case, p in current.get('policies', {}).items():
                alert = eve.get('alert')
                if eve.get('event_type') != 'alert' or not isinstance(alert, dict) or alert.get('signature_id') not in p['signature_ids']:
                    continue
                if eve.get('src_ip') != p['src_ip'] or eve.get('dest_ip') != p['dest_ip']:
                    continue
                message = {'case': case, 'trial_id': p['trial_id'], 'eve': eve}
                delivered = deliver('/events', message, {'case': case, 'trial_id': p['trial_id']})
                break
        if delivered and observations:
            delivered = deliver('/r3/events', {'events': observations}, {'operation': 'r3_batch'})
        if delivered:
            cursor['offset'] = end
            save_cursor()
        else:
            time.sleep(1)

if __name__ == '__main__':
    main(*sys.argv[1:])
