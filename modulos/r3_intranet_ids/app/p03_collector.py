"""Lee EVE real, conserva el evento y lo entrega por mTLS al receptor."""
import http.client
import json
import ssl
import sys
import time
from pathlib import Path
from datetime import datetime, timezone

def main(config='/etc/sdn-p03/collector.json'):
    c = json.loads(Path(config).read_text())
    ctx = ssl.create_default_context(cafile=c['ca']);ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(c['cert'], c['key'])
    state = Path(c['state']);state.mkdir(parents=True, exist_ok=True)
    checkpoint = state/'cursor.json'
    cursor = json.loads(checkpoint.read_text()) if checkpoint.exists() else None
    def log(obj):
        with (state/'deliveries.jsonl').open('a') as f:f.write(json.dumps(obj, default=str)+'\n')
    while True:
        path = Path(c['eve'])
        if not path.exists():
            time.sleep(.25);continue
        stat = path.stat()
        if cursor is None:
            cursor = {'inode': stat.st_ino, 'offset': stat.st_size}
        elif cursor['inode'] != stat.st_ino or cursor['offset'] > stat.st_size:
            cursor = {'inode': stat.st_ino, 'offset': 0}
        with path.open() as f:
            f.seek(cursor['offset']);line = f.readline();end = f.tell()
        if not line.endswith('\n'):
            time.sleep(.1);continue
        delivered = True
        try:
            eve = json.loads(line)
            current = json.loads(Path(config).read_text())
            for case, p in current['policies'].items():
                if eve.get('event_type') != 'alert' or eve.get('alert', {}).get('signature_id') not in p['signature_ids']:
                    continue
                if eve.get('src_ip') != p['src_ip'] or eve.get('dest_ip') != p['dest_ip']:
                    continue
                message = {'case': case, 'trial_id': p['trial_id'], 'eve': eve}
                delivered = False
                for attempt in range(3):
                    connection = http.client.HTTPSConnection('192.168.0.20', 9443, context=ctx, timeout=6)
                    try:
                        connection.request('POST', '/events', json.dumps(message), {'Content-Type': 'application/json'})
                        response = connection.getresponse();body = response.read(131073)
                        log({'at': datetime.now(timezone.utc).isoformat(), 'case': case, 'trial_id': p['trial_id'], 'http_status': response.status, 'response': body.decode(errors='replace')})
                        if response.status in (200, 400):
                            delivered = True;break
                    except Exception as exc:
                        log({'at': datetime.now(timezone.utc).isoformat(), 'error': type(exc).__name__, 'attempt': attempt+1})
                    finally:
                        connection.close()
                    time.sleep(.5)
                break
        except (ValueError, TypeError) as exc:
            log({'error': type(exc).__name__, 'operation': 'read'})
        if delivered:
            cursor['offset'] = end
            temp = checkpoint.with_suffix('.tmp');temp.write_text(json.dumps(cursor));temp.replace(checkpoint)
        else:
            time.sleep(1)

if __name__ == '__main__':
    main(*sys.argv[1:])
