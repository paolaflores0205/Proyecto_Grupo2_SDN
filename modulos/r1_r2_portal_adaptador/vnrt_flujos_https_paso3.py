"""Compatibility names, now loaded from inventory instead of Matthew's network."""
import collections,json,os,urllib.request,ssl
from pathlib import Path
_P03_CREDENTIALS=Path(os.environ.get('CREDENTIALS_DIRECTORY','/etc/sdn-p03/pki'))
_TLS_CONTEXT=ssl.create_default_context(cafile=str(_P03_CREDENTIALS/'ca.crt'))
_TLS_CONTEXT.minimum_version=ssl.TLSVersion.TLSv1_2
_TLS_CONTEXT.load_cert_chain(str(_P03_CREDENTIALS/'app-client.crt'),str(_P03_CREDENTIALS/'app-client.key'))
C=json.loads(Path(os.environ.get('SDN_TOPOLOGY','/etc/sdn-g2/topology.json')).read_text())
DPID={n:s['dpid'] for n,s in C['switches'].items()}
ADJ={n:s['links'] for n,s in C['switches'].items()}
HOSTS={n:(s['switch'],s['port'],s['mac'],s['ip']) for n,s in C['nodes'].items()}
_REST_OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=_TLS_CONTEXT))

def api(path,method='GET',data=None):
    req=urllib.request.Request('https://192.168.0.10:9444'+path,
        data=None if data is None else json.dumps(data).encode(),
        headers={'Content-Type':'application/json'},method=method)
    opener=_REST_OPENER
    with opener.open(req,timeout=5) as response:return json.load(response)
def path(src,dst):
    queue=collections.deque([(src,[src])]);seen=set()
    while queue:
        node,route=queue.popleft()
        if node==dst:return route
        if node in seen:continue
        seen.add(node)
        queue.extend((n,route+[n]) for n in ADJ[node])
    raise RuntimeError('No path')
def stored_names():
    result=set()
    for entries in api('/wm/staticflowpusher/list/all/json').values():
        if isinstance(entries,list):
            for entry in entries:result.update(entry)
        elif isinstance(entries,dict):result.update(entries)
    return result
