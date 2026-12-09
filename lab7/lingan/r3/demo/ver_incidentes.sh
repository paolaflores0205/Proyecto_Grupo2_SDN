#!/bin/bash
# Demo R3: muestra cada decisión nueva del receptor R3 en una línea.
tail -n0 -F /var/lib/sdn-p03/receiver/r3/incidentes.jsonl | python3 -u -c "
import json, sys
from datetime import datetime
t = lambda s: datetime.fromisoformat(s.replace('Z', '+00:00'))
for linea in sys.stdin:
    r = json.loads(linea)
    extra = ''
    if r['t_regla_verificada']:
        extra = ' | alerta->regla %.0f ms' % ((t(r['t_regla_verificada']) - t(r['t_alerta'])).total_seconds() * 1000)
    print(r['t_alerta'][11:19], 'inc', r['id_incidente'][-6:], '|', r['amenaza'], r['src_ip'], '->', r['dst_ip'], '|', r['accion'], '(' + r['motivo'] + ')', extra, flush=True)
"
