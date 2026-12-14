"""R3: correlaciÃƒÂ³n, ubicaciÃƒÂ³n fÃƒÂ­sica y mitigaciÃƒÂ³n acotada al servicio de ensayo."""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3

from r5 import (Rejected, Mitigator, SimulatedSwitch, canonical, ipv4,
                normalize_eve, read_policy, timestamp)
from floodlight import FloodlightSwitch, LocalHTTP, IntegrationError


class ScanDetector:
    """20 puertos distintos en 10 s; EVE fuera de orden no retrocede la ventana.

    Una instancia corresponde a un trial y a una captura designada de sw2.
    Los SYN a un mismo puerto nunca satisfacen la condiciÃƒÂ³n.
    """
    def __init__(self, source, destination, window=10, threshold=20):
        self.source, self.destination = ipv4(source), ipv4(destination)
        self.window, self.threshold = window, threshold
        self.ports = {}
        self.latest = float('-inf')
        self.triggered = False

    def feed(self, eve):
        if (eve.get('event_type') != 'alert' or eve.get('proto') != 'TCP'
                or eve.get('src_ip') != self.source or eve.get('dest_ip') != self.destination
                or eve.get('alert', {}).get('signature_id') != 1000002):
            return None
        port = eve.get('dest_port')
        if type(port) is not int or not 8080 <= port <= 8099:
            return None
        t = timestamp(eve.get('timestamp')).timestamp()
        self.latest = max(t, self.latest)
        if t < self.latest - self.window:
            return None
        self.ports[port] = max(t, self.ports.get(port, float('-inf')))
        self.ports = {p: ts for p, ts in self.ports.items() if ts >= self.latest-self.window}
        if len(self.ports) < self.threshold or self.triggered:
            return None
        self.triggered = True
        return {'condition_at': datetime.fromtimestamp(self.latest, timezone.utc).isoformat(),
                'distinct_ports': len(self.ports), 'window_seconds': self.window,
                'original_eve': eve}


def check_binding(*, observed_ip, observed_mac, observed_port, lease):
    """El puerto observado procede de OVS, nunca se infiere del paquete espejo."""
    if observed_port is None:
        raise Rejected('Falta el puerto real observado en el switch')
    expected_port = lease['ingress_port']
    if type(observed_port) is not int or type(expected_port) is not int:
        raise Rejected('El puerto debe ser entero')
    # La concesiÃƒÂ³n se selecciona por puerto fÃƒÂ­sico del emisor; no por su IP falsa.
    if observed_port != expected_port:
        raise Rejected('La concesiÃƒÂ³n no corresponde al puerto fÃƒÂ­sico observado')
    valid = (ipv4(observed_ip) == ipv4(lease['ip'])
             and observed_mac.lower() == lease['mac'].lower())
    return {'valid': valid, 'offending_port': None if valid else observed_port,
            'lease_ip': lease['ip'], 'observed_ip': observed_ip,
            'reason': 'binding vÃƒÂ¡lido' if valid else 'IP/MAC incompatibles con el puerto'}


class IncidentGate:
    """Una decisiÃƒÂ³n por caso/origen/servicio/trial, conservada tras reinicios.

    Nuevas alertas del mismo estÃƒÂ­mulo no renuevan la regla de 30 s. El siguiente
    ensayo utiliza un trial_id nuevo, una vez verificado el retiro del anterior.
    """
    def __init__(self, database):
        self.conn = sqlite3.connect(str(database), isolation_level=None)
        self.conn.execute('PRAGMA busy_timeout=5000')
        self.conn.execute('CREATE TABLE IF NOT EXISTS incidents '
                          '(scope TEXT PRIMARY KEY, event_id TEXT NOT NULL, created_at TEXT NOT NULL)')

    def reserve(self, case, event):
        key = canonical([event['trial_id'], case, event['src_ip'],
                         event['dest_ip'], event['proto'], event['dest_port']])
        cur = self.conn.execute('INSERT OR IGNORE INTO incidents VALUES(?,?,?)',
                                (key, event['event_id'], datetime.now(timezone.utc).isoformat()))
        return cur.rowcount == 1

    def close(self):
        self.conn.close()


def avz12_policy(raw):
    p = read_policy(raw)
    if p['duration_seconds'] not in (30, 60) or p['max_event_age_seconds'] > 120:
        raise Rejected('AVZ12 admite 30 s (original) o 60 s (expo) y una edad máxima de 120 s')
    if p['dest_port'] not in {8080, 8081} or p['protocol'] != 'TCP':
        raise Rejected('Este adaptador solo habilita el HTTP TCP/8080 o TCP/8081 de ensayo')
    # La API tambiÃƒÂ©n usa 8080, pero en una IP de gestiÃƒÂ³n. Proteger ambas dimensiones.
    import ipaddress
    for address in (p['src_ip'], p['dest_ip']):
        ip = ipaddress.ip_address(address)
        if ip not in ipaddress.ip_network('192.168.10.0/24') and ip != ipaddress.ip_address('203.0.113.2'):
            raise Rejected('Extremo ajeno a las redes de datos/exterior del piloto')
        if address in {'192.168.10.10', '192.168.10.254'}:
            raise Rejected('No se bloquea el servicio de app ni el gateway')
    if p['signature_ids'] not in ([1000002], [1000003], [1000005]):
        raise Rejected('La polÃƒÂ­tica debe seleccionar una ÃƒÂºnica firma del plan')
    return p


def event_from_eve(eve, policy, case):
    sid = {'I01': 1000002, 'I03': 1000003, 'E02': 1000005, 'E04': 1000005}[case]
    if eve.get('alert', {}).get('signature_id') != sid:
        raise Rejected('La firma no corresponde al caso')
    event_id = hashlib.sha256(canonical([policy['sensor_id'], policy['trial_id'], case, eve]).encode()).hexdigest()
    event = normalize_eve(eve, event_id=event_id, trial_id=policy['trial_id'],
                          sensor_id=policy['sensor_id'], source_mode=policy['source_mode'],
                          direction='request')
    # El SYN que completa I01 puede ser al puerto 8099. La medida adicional
    # corresponde al servicio autorizado 8080; conservar el EVE sin alterarlo.
    if case == 'I01':
        event['dest_port'] = 8080
    return event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['check', 'apply', 'retire'])
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--event', type=Path)
    parser.add_argument('--event-id')
    parser.add_argument('--database', type=Path)
    parser.add_argument('--enable-writes', action='store_true')
    args = parser.parse_args()
    try:
        from r5 import validate_event, build_rule
        policy = avz12_policy(json.loads(args.policy.read_text(encoding='utf-8')))
        writes = args.action != 'check'
        if writes and (not args.enable_writes or args.database is None):
            raise Rejected('Escritura requiere --enable-writes y bitÃƒÂ¡cora propia --database')
        backend = FloodlightSwitch(policy['switch_dpid'], enable_writes=writes)
        if args.action == 'check':
            event = validate_event(json.loads(args.event.read_text()), policy, datetime.now(timezone.utc))
            rule = build_rule(event, policy)
            result = {'status': 'PREFLIGHT_READ_ONLY', 'rule': rule, 'checks': backend.preflight(rule)}
        else:
            if args.action == 'retire' and (not args.database.is_file() or not args.event_id):
                raise Rejected('Retiro requiere bitÃƒÂ¡cora existente y event-id')
            engine = Mitigator(args.database, policy, backend)
            try:
                result = (engine.retire(args.event_id) if args.action == 'retire' else
                          engine.process(json.loads(args.event.read_text())))
            finally:
                engine.close()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result['status'] in {'PREFLIGHT_READ_ONLY', 'RULE_VERIFIED_TRAFFIC_PENDING',
                                        'RULE_RETIRED_RECOVERY_PENDING', 'DUPLICATE'} else 2
    except (Rejected, IntegrationError, ValueError, OSError, TypeError) as exc:
        print(json.dumps({'status': 'STOPPED', 'reason': str(exc)}, ensure_ascii=False))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
