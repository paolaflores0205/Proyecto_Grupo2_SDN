"""Receptor de EVE autenticado; conserva la logica R3/R5 ya desarrollada."""
import hashlib
import json
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from p03_tls import JSONHandler, TLSServer, server_context, PrivateHTTPS
from r3 import avz12_policy, event_from_eve, IncidentGate, ScanDetector
from r5 import Mitigator, validate_event, canonical, Rejected, identifier
from floodlight import FloodlightSwitch
from r3_general import GeneralR3

def append(path, obj):
    with Path(path).open('a') as f:
        f.write(json.dumps(obj, default=str)+'\n')

def select_policy(c, message):
    if not isinstance(message, dict) or set(message) != {'trial_id', 'case', 'eve'}:
        raise Rejected('Sobre de evento invalido')
    case = message['case']
    p = avz12_policy(c['policies'][case])
    if p['source_mode'] != 'live' or message['trial_id'] != p['trial_id']:
        raise Rejected('Ensayo o modo de origen no autorizado')
    return case, p

def main(config='/etc/sdn-p03/receiver.json'):
    c = json.loads(Path(config).read_text())
    folder = Path(c['state']);folder.mkdir(parents=True, exist_ok=True)
    engines = {}
    r3 = GeneralR3(c["r3"], PrivateHTTPS(), folder / "r3") if "r3" in c else None
    def engine_for(case, policy):
        key = (case, policy['trial_id'])
        if key not in engines:
            identifier(policy['trial_id'], 'trial_id')
            work = folder/(case+'-'+policy['trial_id']);work.mkdir(exist_ok=True)
            backend = FloodlightSwitch(policy['switch_dpid'], enable_writes=True, request=PrivateHTTPS())
            engines[key] = (Mitigator(work/'mitigation.sqlite', policy, backend), IncidentGate(work/'incidents.sqlite'), ScanDetector(policy['src_ip'], policy['dest_ip']))
        return engines[key]
    def cleanup():
        # Retirar tambien la definicion persistida al vencer el plazo original.
        for engine, _, _ in list(engines.values()):
            for result_text, event_text in engine.conn.execute('SELECT result_json,event_json FROM events').fetchall():
                result, event = json.loads(result_text), json.loads(event_text)
                if result.get('status') == 'RULE_RETIRED_RECOVERY_PENDING':
                    continue
                if datetime.now(timezone.utc) >= datetime.fromisoformat(result['received_at'])+timedelta(seconds=engine.policy['duration_seconds']):
                    append(folder/'retirements.jsonl', engine.retire(event['event_id']))
    # Recuperar las bitacoras de los ensayos activos antes de aceptar eventos.
    for case, policy in c.get('policies', {}).items():
        engine_for(case, avz12_policy(policy))
    class Server(TLSServer):
        def service_actions(self):
            try:
                cleanup()
            except Exception as exc:
                append(folder/'errors.jsonl', {'at': datetime.now(timezone.utc).isoformat(), 'operation': 'retire', 'error': type(exc).__name__})
            if r3 is not None:
                try:
                    r3.cleanup()
                except Exception as exc:
                    append(folder/'errors.jsonl', {'at': datetime.now(timezone.utc).isoformat(),
                                                   'operation': 'r3_retire', 'error': type(exc).__name__})
    class Handler(JSONHandler):
        def authorized(self):
            return self.identity('sdn-p03-ids') and self.client_address[0] == '192.168.0.30'
        def do_GET(self):
            if not self.authorized():
                self.reply(403, {'error': 'Identidad no autorizada'});return
            if self.path != '/health':
                self.reply(404, {'error': 'Ruta desconocida'});return
            self.reply(200, {'service': 'sdn-p03-events', 'mtls': True, 'source_mode': 'live',
                             'cases': list(c.get('policies', {})), 'r3': r3.mode if r3 else 'disabled'})
        def do_POST(self):
            if not self.authorized() or self.path not in ('/events', '/r3/events'):
                self.reply(403, {'error': 'Identidad o ruta no autorizada'});return
            if self.path == '/r3/events':
                self.r3_events()
                return
            try:
                message = json.loads(self.body())
                # Recargar solo el contexto de ensayos; certificados y servicio no cambian.
                current = json.loads(Path(config).read_text())
                case, policy = select_policy(current, message)
                eve = message['eve'];now = datetime.now(timezone.utc)
                event = event_from_eve(eve, policy, case)
                event = validate_event(event, policy, now)
                engine, gate, detector = engine_for(case, policy)
                append(folder/'eve.original.jsonl', {'received_at': now.isoformat(), 'case': case, 'trial_id': policy['trial_id'], 'eve': eve})
                condition = detector.feed(eve) if case == 'I01' else True
                if condition is None:
                    result = {'status': 'OBSERVATION_ONLY'}
                elif not gate.reserve(case, event):
                    result = {'status': 'INCIDENT_ALREADY_DECIDED_NO_RENEWAL'}
                else:
                    result = engine.process(event)
                    result.update(alert_received_at=now.isoformat(), rule_result_at=datetime.now(timezone.utc).isoformat(), transport='mTLS', sensor_cn='sdn-p03-ids')
                append(folder/'decisions.jsonl', {'case': case, 'trial_id': policy['trial_id'], 'event_id': event['event_id'], 'result': result})
                self.reply(200, result)
            except (Rejected, ValueError, KeyError, TypeError) as exc:
                append(folder/'rejected.jsonl', {'at': datetime.now(timezone.utc).isoformat(), 'reason': str(exc)})
                self.reply(400, {'status': 'REJECTED', 'reason': str(exc)})
            except Exception as exc:
                append(folder/'errors.jsonl', {'at': datetime.now(timezone.utc).isoformat(), 'operation': 'event', 'error': type(exc).__name__})
                self.reply(503, {'status': 'FAILED', 'reason': type(exc).__name__})
        def r3_events(self):
            if r3 is None:
                self.reply(404, {"status": "R3_DISABLED"})
                return
            try:
                message = json.loads(self.body())
                events = message.get("events") if isinstance(message, dict) else None
                if not isinstance(events, list) or not 1 <= len(events) <= 64:
                    raise ValueError("Lote R3 inválido")
            except (ValueError, TypeError):
                self.reply(400, {"status": "REJECTED"})
                return
            results = []
            try:
                for eve in events:
                    try:
                        results.append(r3.process(eve))
                    except (Rejected, KeyError, ValueError, TypeError):
                        results.append({"status": "REJECTED"})
            except Exception as exc:
                append(folder/'errors.jsonl', {'at': datetime.now(timezone.utc).isoformat(),
                                              'operation': 'r3_event', 'error': type(exc).__name__})
                self.reply(503, {"status": "FAILED"})
                return
            self.reply(200, {"results": results})

    with Server(('192.168.0.20', 9443), Handler) as server:
        server.context = server_context(c)
        server.serve_forever(poll_interval=.5)

if __name__ == '__main__':
    main(*sys.argv[1:])
