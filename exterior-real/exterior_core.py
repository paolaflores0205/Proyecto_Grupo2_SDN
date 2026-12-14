"""Native external-client grants. Own tables, sessions and flow prefix only."""
from __future__ import annotations

import argparse
from collections import deque
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PREFIX = "g2-expo-native-"
SERVICES = {"lms": ("h5", 443), "notas": ("h4", 443), "administracion": ("h4", 8443)}


def configuration(path=None):
    value = json.loads(Path(path or os.environ.get("SDN_EXTERIOR_CONFIG", "/etc/sdn-expo-exterior/config.json")).read_text())
    if ipaddress.ip_address(value["external_ip"]) not in ipaddress.ip_network("203.0.113.64/27"):
        raise ValueError("External lab identity outside reserved demo range")
    if ipaddress.ip_address(value["hotspot_ip"]) not in ipaddress.ip_network("192.168.0.0/16"):
        raise ValueError("Invalid hotspot address")
    if value["gateway_switch"] != "sw5" or value["gateway_port"] != 3:
        raise ValueError("Expected R5 ingress sw5/3")
    return value


def hops(topology, target):
    destination = topology["nodes"][target]
    pending = deque([("sw5", ["sw5"])])
    seen = set()
    while pending:
        switch, path = pending.popleft()
        if switch == destination["switch"]:
            for index, current in enumerate(path):
                links = topology["switches"][current]["links"]
                incoming = 3 if index == 0 else links[path[index-1]]
                outgoing = destination["port"] if index == len(path)-1 else links[path[index+1]]
                yield current, incoming, outgoing
            return
        if switch not in seen:
            seen.add(switch)
            pending.extend((n, path+[n]) for n in topology["switches"][switch]["links"] if n not in seen)
    raise RuntimeError("External route unavailable")


def rule(topology, switch, name, priority, actions, seconds=0, **match):
    return {"switch":topology["switches"][switch]["dpid"], "name":PREFIX+name,
            "table":"0", "priority":str(priority), "active":"true", "idle_timeout":"0",
            "hard_timeout":str(seconds), "actions":actions, **{k:str(v) for k,v in match.items()}}


def tcp_rules(topology, cfg, node, port, tag, priority, seconds=0, observe=False):
    server = topology["nodes"][node]
    result = []
    for switch, incoming, outgoing in hops(topology, node):
        for returning in (False, True):
            srcmac, dstmac = (server["mac"], cfg["gateway_mac"]) if returning else (cfg["gateway_mac"], server["mac"])
            srcip, dstip = (server["ip"], cfg["external_ip"]) if returning else (cfg["external_ip"], server["ip"])
            actions = "output="+str(incoming if returning else outgoing)
            if observe and switch == "sw5" and not returning:
                actions += ",output=controller"
            result.append(rule(topology, switch, f"{tag}-{switch}-{int(returning)}", priority, actions, seconds,
                               in_port=outgoing if returning else incoming, eth_type="0x0800", ip_proto=6,
                               eth_src=srcmac, eth_dst=dstmac, ipv4_src=srcip+"/32", ipv4_dst=dstip+"/32",
                               **{"tcp_src" if returning else "tcp_dst":port}))
    return result


def baseline(topology, cfg):
    result = tcp_rules(topology, cfg, "app", 443, "base-portal", 2500, observe=True)
    for node in ("app", "h4", "h5"):
        server = topology["nodes"][node]
        for switch, incoming, outgoing in hops(topology, node):
            for returning in (False, True):
                result.append(rule(topology, switch, f"base-arp-{node}-{switch}-{int(returning)}",2500,
                    "output="+str(incoming if returning else outgoing),
                    in_port=outgoing if returning else incoming,eth_type="0x0806",
                    eth_src=server["mac"] if returning else cfg["gateway_mac"],
                    arp_spa=server["ip"] if returning else cfg["gateway_data_ip"],
                    arp_tpa=cfg["gateway_data_ip"] if returning else server["ip"]))
    return result


def decisions(rows, role_id, topology):
    """Match the existing DB matrix and the actual resource inventory exactly."""
    out = {code:False for code in SERVICES}
    for code, (node, port) in SERVICES.items():
        matches = [r for r in rows if r["role_id"] == role_id and r["code"] == code]
        out[code] = len(matches) == 1 and bool(matches[0]["allowed"]) and (
            matches[0]["deployment_state"] == "active" and matches[0]["ip_address"] == topology["nodes"][node]["ip"]
            and matches[0]["port"] == port and matches[0]["transport"] == "TCP")
    return out


def grants(topology, cfg, session, allowed, generation):
    result=[]
    for code, permit in allowed.items():
        if permit:
            node, port = SERVICES[code]
            result += tcp_rules(topology,cfg,node,port,
                f"session-{session[:16]}-{code}-g{generation}",5000+generation,30)
    return result


def _number(value):
    if isinstance(value,dict): value=value.get("value",value.get("portNumber",value))
    value=str(value).lower()
    while value.startswith("0x0x"):value=value[2:]
    return int(value,16) if value.startswith("0x") else int(value)


def _normal(key,value):
    if key in ("eth_type","ip_proto","in_port","tcp_src","tcp_dst"):return _number(value)
    value=str(value).lower()
    return str(ipaddress.ip_network(value if '/' in value else value+'/32',strict=False)) if key.startswith('ipv4_') else value


def actual_contains(expected, actual):
    keys={k for k in expected if k in {"in_port","eth_type","ip_proto","eth_src","eth_dst","ipv4_src","ipv4_dst","tcp_src","tcp_dst","arp_spa","arp_tpa"}}
    match=actual.get("match",{})
    if _number(actual.get("priority",-1)) != int(expected["priority"]) or _number(actual.get("tableId",0)) != 0 or set(match) != keys:return False
    if any(_normal(k,expected[k]) != _normal(k,match[k]) for k in keys):return False
    actions=actual.get("instructions",{}).get("instruction_apply_actions",{}).get("actions","")
    if sorted(actions.lower().split(",")) != sorted(expected["actions"].lower().split(",")):return False
    timeout=_number(actual.get("hardTimeoutSec",0))
    return 0 < timeout <= 30 if int(expected["hard_timeout"]) else timeout == 0


class Backend:
    def __init__(self):
        # Existing service credentials stay on app and are supplied by systemd.
        from vnrt_flujos_https_paso3 import api, C
        from vnrt_portal_paso4 import db
        self.api,self.topology,self.db=api,C,db

    def names(self):
        out=set()
        for entries in self.api('/wm/staticflowpusher/list/all/json').values():
            if isinstance(entries,list):
                for entry in entries:out.update(entry)
            elif isinstance(entries,dict):out.update(entries)
        return {name for name in out if name.startswith(PREFIX)}

    def remove(self,names):
        for name in names:
            if not name.startswith(PREFIX):raise ValueError("Not an external-demo rule")
            self.api('/wm/staticflowpusher/json','DELETE',{'name':name})

    def push(self,rules):
        for entry in rules:
            if 'pushed' not in str(self.api('/wm/staticflowpusher/json','POST',entry)).lower():
                raise RuntimeError('External rule rejected')

    def verify(self,rules):
        for _ in range(8):
            snapshots={}
            for dpid in {r['switch'] for r in rules}:
                data=self.api('/wm/core/switch/'+dpid+'/flow/json')
                if dpid in data:data=data[dpid]
                snapshots[dpid]=data.get('flows',[])
            if all(any(actual_contains(rule,row) for row in snapshots[rule['switch']]) for rule in rules):return
            time.sleep(.25)
        raise RuntimeError('External dataplane not verified')

    def binding(self,cfg):
        matches=[]
        for device in self.api('/wm/device/'):
            ours=cfg['gateway_mac'].lower() in [mac.lower() for mac in device.get('mac',[])]
            if cfg['external_ip'] in device.get('ipv4',[]) and not ours:raise RuntimeError('External IP conflict')
            if not ours:continue
            matches.extend(a for a in device.get('attachmentPoint',[]) if not a.get('errorStatus') and
                           a.get('switchDPID')==self.topology['switches']['sw5']['dpid'] and _number(a.get('port',-1))==3)
        if len(matches)!=1:raise RuntimeError('External ingress identity not observed at sw5/3')
        # A translated source IP is not advertised by ARP. Floodlight learns
        # the gateway MAC/port but can leave its IPv4 list empty. Verify the
        # translated IP against the exact observed ingress rule and counter.
        expected=next(r for r in baseline(self.topology,cfg) if r['name']==PREFIX+'base-portal-sw5-0')
        dpid=self.topology['switches']['sw5']['dpid']
        actual=self.api('/wm/core/switch/'+dpid+'/flow/json')
        if dpid in actual:actual=actual[dpid]
        if not any(actual_contains(expected,row) and _number(row.get('packetCount',row.get('packet_count',0)))>0
                   for row in actual.get('flows',[])):
            raise RuntimeError('Translated source has not crossed the verified sw5/3 portal rule')

    def verify_exact(self,cfg,wanted):
        """No stale external permission may survive a revocation or renewal."""
        switches={self.topology['switches'][name]['dpid'] for name in ('sw5','sw1','sw3')}
        for _ in range(8):
            observed=[]
            for dpid in switches:
                data=self.api('/wm/core/switch/'+dpid+'/flow/json')
                if dpid in data:data=data[dpid]
                for row in data.get('flows',[]):
                    match=row.get('match',{})
                    if _number(row.get('priority',0)) in (5000,5001) and cfg['external_ip'] in (
                            str(match.get('ipv4_src','')).split('/')[0],str(match.get('ipv4_dst','')).split('/')[0]):
                        observed.append((dpid,row))
            if len(observed)==len(wanted) and all(any(r['switch']==dpid and actual_contains(r,row) for r in wanted) for dpid,row in observed):return
            time.sleep(.25)
        raise RuntimeError('Stale external permissions remain in the dataplane')

    def sync(self,cfg):
        with self.db() as conn,conn.cursor() as cur:
            cur.execute("SELECT GET_LOCK('sdn-expo-native',5) AS locked")
            if cur.fetchone()['locked']!=1:raise RuntimeError('External reconciler busy')
            try:
                base=baseline(self.topology,cfg)
                if not {r['name'] for r in base}.issubset(self.names()):
                    self.push(base);self.verify(base)
                cur.execute('SELECT revision FROM policy_revision WHERE id=1');revision=cur.fetchone()['revision']
                cur.execute('''SELECT p.role_id,p.allowed,x.code,x.ip_address,x.port,x.transport,x.deployment_state
                  FROM role_permissions p JOIN resources x ON x.id=p.resource_id''');policies=cur.fetchall()
                cur.execute('''SELECT s.*,u.role_id AS current_role,u.active FROM expo_external_sessions s
                  JOIN users u ON u.id=s.user_id WHERE s.revoked_at IS NULL AND s.expires_at>UTC_TIMESTAMP(6)
                  ORDER BY s.created_at DESC''');rows=cur.fetchall()
                wanted=[];states={};chosen=None
                for row in rows:
                    if row['terminal_ip']!=cfg['external_ip'] or chosen or not row['active'] or row['role_id']!=row['current_role']:continue
                    self.binding(cfg)
                    allowed=decisions(policies,row['role_id'],self.topology)
                    generation=int(time.time()//10)%2
                    wanted=grants(self.topology,cfg,row['token_hash'],allowed,generation)
                    self.push(wanted);self.verify(wanted)
                    cur.execute('SELECT revision FROM policy_revision WHERE id=1')
                    if cur.fetchone()['revision']!=revision:raise RuntimeError('External policy changed during installation')
                    cur.execute('SELECT active,role_id FROM users WHERE id=%s',(row['user_id'],));current=cur.fetchone()
                    if not current['active'] or current['role_id']!=row['role_id']:raise RuntimeError('External identity changed')
                    chosen=row['token_hash'];states={k:'active' if v else 'denied' for k,v in allowed.items()}
                keep={r['name'] for r in wanted}
                self.remove(n for n in self.names() if n.startswith(PREFIX+'session-') and n not in keep)
                self.verify_exact(cfg,wanted)
                cur.execute("UPDATE expo_external_sessions SET state='REVOKED' WHERE revoked_at IS NOT NULL")
                cur.execute("UPDATE expo_external_sessions SET state='EXPIRED' WHERE expires_at<=UTC_TIMESTAMP(6) AND revoked_at IS NULL")
                if chosen:
                    cur.execute("UPDATE expo_external_sessions SET state='ACTIVE',resources_json=%s WHERE token_hash=%s",(json.dumps(states),chosen))
                cur.execute("UPDATE expo_external_sessions SET revoked_at=UTC_TIMESTAMP(6),state='REVOKED' WHERE revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6)"+
                            (' AND token_hash<>%s' if chosen else ''),(chosen,) if chosen else ())
                return states
            except Exception:
                self.remove(n for n in self.names() if n.startswith(PREFIX+'session-'))
                cur.execute("UPDATE expo_external_sessions SET state='FAILED' WHERE revoked_at IS NULL")
                raise
            finally:cur.execute("SELECT RELEASE_LOCK('sdn-expo-native')")

    def reset(self,cfg):
        with self.db() as conn,conn.cursor() as cur:
            cur.execute("SELECT GET_LOCK('sdn-expo-native',5) AS locked")
            if cur.fetchone()['locked']!=1:raise RuntimeError('External reconciler busy')
            try:
                cur.execute("UPDATE expo_external_sessions SET revoked_at=UTC_TIMESTAMP(6),state='REVOKED' WHERE revoked_at IS NULL")
                self.remove(n for n in self.names() if n.startswith(PREFIX+'session-'))
                self.verify_exact(cfg,[])
            finally:cur.execute("SELECT RELEASE_LOCK('sdn-expo-native')")


def operator_handler(backend,cfg):
    class Operator(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            if self.path!='/reset' or self.headers.get('Content-Length')!='2' or self.rfile.read(2)!=b'{}':
                self.send_error(400);return
            try:backend.reset(cfg)
            except Exception:self.send_error(503);return
            body=b'{"reset":true}'
            self.send_response(200);self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    return Operator


def main():
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=('show','daemon','sync','remove'));args=parser.parse_args()
    cfg=configuration();backend=Backend()
    if args.action=='show':print(json.dumps(baseline(backend.topology,cfg),indent=2));return
    if args.action=='remove':backend.remove(backend.names());return
    if args.action=='sync':print(json.dumps(backend.sync(cfg)));return
    operator=ThreadingHTTPServer(('127.0.0.1',9462),operator_handler(Backend(),cfg))
    threading.Thread(target=operator.serve_forever,daemon=True).start()
    while True:
        try:backend.sync(cfg)
        except Exception as error:print(type(error).__name__+': '+str(error),flush=True)
        time.sleep(5)


if __name__=='__main__':main()
