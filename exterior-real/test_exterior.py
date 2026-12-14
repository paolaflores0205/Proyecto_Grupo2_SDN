import copy
import importlib.util
import ipaddress
import json
import socket
import threading
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import Mock, patch

from exterior_core import Backend, PREFIX, SERVICES, actual_contains, baseline, decisions, grants, hops
from install_exterior import gateway_rules, route_unit
from wifi_exterior import PUBLIC, GW_PORTS, Visitors, Server, Handler, supervise_tunnel, diagnose, ssh_detail

TOPOLOGY={'switches':{
 'sw1':{'dpid':'s1','links':{'sw2':1,'sw3':2,'sw5':3}},
 'sw2':{'dpid':'s2','links':{'sw1':1}},'sw3':{'dpid':'s3','links':{'sw1':1}},
 'sw4':{'dpid':'s4','links':{}},'sw5':{'dpid':'s5','links':{'sw1':1}}},
 'nodes':{'app':{'switch':'sw5','port':4,'ip':'192.168.10.10','mac':'00:00:00:00:00:10'},
          'h4':{'switch':'sw3','port':3,'ip':'192.168.10.102','mac':'00:00:00:00:00:04'},
          'h5':{'switch':'sw3','port':4,'ip':'192.168.10.101','mac':'00:00:00:00:00:05'}}}
CFG={'external_ip':'203.0.113.70','gateway_ip':'192.168.0.1','gateway_data_ip':'192.168.10.254',
     'gateway_mac':'00:00:00:00:00:70','gateway_switch':'sw5','gateway_port':3,
     'hotspot_ip':'192.168.137.1','public_ports':PUBLIC}


def policies():
    allowed={1:{'lms'},2:{'lms','notas'},3:{'administracion'},4:set()}
    return [{'role_id':role,'code':code,'allowed':code in permits,'deployment_state':'active',
             'ip_address':TOPOLOGY['nodes'][node]['ip'],'port':port,'transport':'TCP'}
            for role,permits in allowed.items() for code,(node,port) in SERVICES.items()]


class NetworkTests(unittest.TestCase):
    def test_every_path_starts_at_real_sw5_exterior_port(self):
        for target in ('app','h4','h5'):
            path=list(hops(TOPOLOGY,target))
            self.assertEqual(path[0][:2],('sw5',3))
            self.assertNotIn('sw2',[item[0] for item in path])
        self.assertEqual(list(hops(TOPOLOGY,'app')),[('sw5',3,4)])

    def test_public_baseline_only_opens_portal_and_fixed_arp(self):
        entries=baseline(TOPOLOGY,CFG)
        tcp=[r for r in entries if r['eth_type']=='0x0800']
        self.assertEqual(len(tcp),2)
        self.assertTrue(all(r.get('tcp_src',r.get('tcp_dst'))=='443' for r in tcp))
        self.assertTrue(all('192.168.10.10' in (r['ipv4_src'].split('/')[0],r['ipv4_dst'].split('/')[0]) for r in tcp))
        self.assertIn('output=controller',tcp[0]['actions'])
        self.assertTrue(all(r['name'].startswith(PREFIX) and int(r['priority'])<32000 for r in entries))

    def test_all_roles_follow_existing_matrix(self):
        for role,expected in ((1,{'lms'}),(2,{'lms','notas'}),(3,{'administracion'}),(4,set()),(99,set())):
            allowed=decisions(policies(),role,TOPOLOGY)
            self.assertEqual({code for code,value in allowed.items() if value},expected)
            generated=grants(TOPOLOGY,CFG,'a'*64,allowed,1)
            for rule in generated:
                self.assertEqual(rule['hard_timeout'],'30')
                self.assertEqual(rule['table'],'0')
                self.assertEqual(rule['priority'],'5001')
                self.assertIn(CFG['external_ip'],(rule['ipv4_src'].split('/')[0],rule['ipv4_dst'].split('/')[0]))
            self.assertEqual(bool(generated),bool(expected))

    def test_wrong_resource_configuration_and_duplicate_policy_fail_closed(self):
        for key,value in (('ip_address','192.168.0.20'),('port',22),('transport','UDP'),('deployment_state','inactive')):
            rows=policies();next(r for r in rows if r['role_id']==1 and r['code']=='lms')[key]=value
            self.assertFalse(decisions(rows,1,TOPOLOGY)['lms'])
        rows=policies();rows.append(copy.deepcopy(rows[0]))
        self.assertFalse(decisions(rows,1,TOPOLOGY)['lms'])

    def test_nat_only_names_four_fixed_services_and_preserves_management(self):
        source=gateway_rules()
        self.assertEqual(source.count('dnat to'),4)
        self.assertEqual(source.count('snat to'),1)
        self.assertNotIn('flush',source)
        self.assertNotIn('hook forward',source)
        self.assertNotIn('hook prerouting',source)
        self.assertIn('oifname "ens4"',source)
        self.assertNotIn('192.168.0.20:',source)
        for port in GW_PORTS.values():self.assertIn('dport '+str(port)+' ',source)
        self.assertIn('dnat to 192.168.10.102:8443',source)
        self.assertIn('203.0.113.70/32',route_unit('ens5'))
        with self.assertRaises(ValueError):route_unit('ens3')

    def test_binding_needs_unique_ip_mac_and_sw5_port(self):
        backend=Backend.__new__(Backend);backend.topology=TOPOLOGY
        device={'ipv4':[CFG['external_ip']],'mac':[CFG['gateway_mac']],
                'attachmentPoint':[{'switchDPID':'s5','port':3}]}
        expected=baseline(TOPOLOGY,CFG)[0]
        keys=('in_port','eth_type','ip_proto','eth_src','eth_dst','ipv4_src','ipv4_dst','tcp_src','tcp_dst')
        observed={'priority':expected['priority'],'tableId':'0x0','hardTimeoutSec':'0','packetCount':'3',
                  'match':{k:expected[k] for k in keys if k in expected},
                  'instructions':{'instruction_apply_actions':{'actions':expected['actions']}}}
        backend.api=lambda path:[device] if path=='/wm/device/' else {'flows':[observed]}
        backend.binding(CFG)
        device['ipv4']=[]
        backend.binding(CFG)
        observed['packetCount']='0'
        with self.assertRaises(RuntimeError):backend.binding(CFG)
        observed['packetCount']='3'
        for field,value in (('switchDPID','s2'),('port',4)):
            bad=copy.deepcopy(device);bad['attachmentPoint'][0][field]=value
            backend.api=lambda path:[bad] if path=='/wm/device/' else {'flows':[observed]}
            with self.assertRaises(RuntimeError):backend.binding(CFG)
        conflict=copy.deepcopy(device);conflict['mac']=['00:00:00:00:00:99']
        conflict['ipv4']=[CFG['external_ip']]
        backend.api=lambda path:[device,conflict] if path=='/wm/device/' else {'flows':[observed]}
        with self.assertRaises(RuntimeError):backend.binding(CFG)

    def test_verification_requires_actual_actions_binding_and_lease(self):
        expected=grants(TOPOLOGY,CFG,'a'*64,{'lms':True},0)[0]
        keys=('in_port','eth_type','ip_proto','eth_src','eth_dst','ipv4_src','ipv4_dst','tcp_src','tcp_dst')
        actual={'priority':expected['priority'],'tableId':'0x0','hardTimeoutSec':'30',
                'match':{key:expected[key] for key in keys if key in expected},
                'instructions':{'instruction_apply_actions':{'actions':expected['actions']}}}
        self.assertTrue(actual_contains(expected,actual))
        bad=copy.deepcopy(actual);bad['hardTimeoutSec']='0';self.assertFalse(actual_contains(expected,bad))
        bad=copy.deepcopy(actual);bad['match']['in_port']='4';self.assertFalse(actual_contains(expected,bad))
        bad=copy.deepcopy(actual);bad['instructions']={};self.assertFalse(actual_contains(expected,bad))

    def test_cleanup_never_deletes_other_modules(self):
        backend=Backend.__new__(Backend);backend.api=lambda *args:None
        with self.assertRaises(ValueError):backend.remove(['g2-r5-some-drop'])

    def test_first_trial_does_not_mix_two_phones(self):
        visitors=Visitors()
        self.assertTrue(visitors.acquire('192.168.137.2'))
        self.assertFalse(visitors.acquire('192.168.137.3'))
        visitors.release()
        self.assertFalse(visitors.acquire('192.168.137.3'))
        visitors.last-=901
        self.assertTrue(visitors.acquire('192.168.137.3'))

    def test_laptop_cannot_occupy_phone_identity(self):
        visitors=Visitors()
        self.assertFalse(visitors.acquire('192.168.137.1'))
        self.assertIsNone(visitors.ip)
        self.assertTrue(visitors.acquire('192.168.137.182'))
        reserved=Visitors(client_ip='192.168.137.182')
        self.assertFalse(reserved.acquire('192.168.137.3'))
        self.assertTrue(reserved.acquire('192.168.137.182'))

    def test_plain_http_redirects_without_reserving_phone(self):
        server=Server(('127.0.0.1',0),Handler)
        server.network=ipaddress.ip_network('127.0.0.1/32');server.visitors=Visitors()
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with socket.create_connection(server.server_address,timeout=2) as client:
                client.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n')
                response=client.recv(4096)
            self.assertIn(b'307 Temporary Redirect',response)
            self.assertIn(('Location: https://127.0.0.1:'+str(server.server_address[1])+'/').encode(),response)
            self.assertIsNone(server.visitors.ip)
        finally:server.shutdown();server.server_close()


class TransportRecoveryTests(unittest.TestCase):
    def test_diagnostic_stops_at_failed_gateway_and_shows_ssh_reason(self):
        result=types.SimpleNamespace(returncode=255,stdout=b'',stderr=b'Host key verification failed.')
        with patch('wifi_exterior.subprocess.run',return_value=result) as run, patch('builtins.print') as output:
            self.assertEqual(diagnose(),1)
        self.assertEqual(run.call_count,1)
        self.assertIn('verificar la clave',str(output.call_args_list))
        self.assertNotIn('/reset',str(run.call_args_list))

    def test_diagnostic_reaches_app_without_resetting_the_external_session(self):
        result=types.SimpleNamespace(returncode=0,stdout=b'active',stderr=b'')
        with patch('wifi_exterior.subprocess.run',return_value=result) as run, patch('builtins.print'):
            self.assertEqual(diagnose(),0)
        self.assertEqual(run.call_count,2)
        self.assertIn('192.168.0.20',str(run.call_args_list))
        self.assertNotIn('/reset',str(run.call_args_list))
        self.assertNotIn('9462/reset',str(run.call_args_list))

    def test_authentication_error_is_reported_without_reading_private_keys(self):
        result=types.SimpleNamespace(returncode=255,stderr=b'ubuntu@192.168.0.20: Permission denied (publickey,password).')
        self.assertIn('clave autorizada',ssh_detail(result))
        self.assertIn('192.168.0.20',ssh_detail(result))

    def test_phone_cannot_reach_upstream_while_transport_is_recovering(self):
        server=Server(('127.0.0.1',0),Handler)
        server.network=ipaddress.ip_network('127.0.0.1/32');server.visitors=Visitors()
        server.transport_ready=threading.Event()
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with socket.create_connection(server.server_address,timeout=2) as client:
                with patch('wifi_exterior.socket.create_connection') as upstream:
                    client.sendall(b'\x16\x03\x03\x00\x03abc')
                    self.assertEqual(client.recv(4096),b'')
                    upstream.assert_not_called()
            self.assertIsNone(server.visitors.ip)
        finally:server.shutdown();server.server_close()

    def test_ssh_exit_reconnects_and_resets_permissions_before_accepting_clients(self):
        ready=threading.Event()
        class Tunnel:
            def __init__(self):self.alive=True
            def poll(self):return None if self.alive else 255
            def wait(self,timeout=None):
                if not ready.is_set():raise AssertionError('Transport was not made ready after reset')
                self.alive=False;return 255
        with patch('wifi_exterior.subprocess.Popen',side_effect=[Tunnel(),Tunnel()]) as start, \
             patch('wifi_exterior.subprocess.run',return_value=types.SimpleNamespace(returncode=0)) as reset, \
             patch('wifi_exterior.time.sleep',side_effect=[None,KeyboardInterrupt]) as pause:
            with self.assertRaises(KeyboardInterrupt):supervise_tunnel(['ssh.exe'],['reset'],ready)
        self.assertEqual(start.call_count,2);self.assertEqual(reset.call_count,2)
        self.assertEqual([call.args[0] for call in pause.call_args_list],[2,4])
        self.assertFalse(ready.is_set())

    def test_failed_reset_keeps_clients_disabled_and_cleans_up_tunnel(self):
        ready=Mock();tunnel=Mock();tunnel.poll.return_value=None
        with patch('wifi_exterior.subprocess.Popen',return_value=tunnel), \
             patch('wifi_exterior.subprocess.run',return_value=types.SimpleNamespace(returncode=255)), \
             patch('wifi_exterior.time.sleep',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):supervise_tunnel(['ssh.exe'],['reset'],ready)
        ready.set.assert_not_called();tunnel.terminate.assert_called_once()
        tunnel.wait.assert_called_once_with(timeout=5)

    def test_operator_interrupt_stops_without_reconnecting(self):
        ready=threading.Event();tunnel=Mock();tunnel.poll.return_value=None
        tunnel.wait.side_effect=[KeyboardInterrupt,0]
        with patch('wifi_exterior.subprocess.Popen',return_value=tunnel), \
             patch('wifi_exterior.subprocess.run',return_value=types.SimpleNamespace(returncode=0)), \
             patch('wifi_exterior.time.sleep') as pause:
            with self.assertRaises(KeyboardInterrupt):supervise_tunnel(['ssh.exe'],['reset'],ready)
        self.assertFalse(ready.is_set());pause.assert_not_called()
        tunnel.terminate.assert_called_once()


try:
    from flask import Flask
except ImportError:Flask=None


@unittest.skipIf(Flask is None,'Run portal integration tests on app, where Flask is already installed')
class PortalTests(unittest.TestCase):
    def setUp(self):
        self.app=Flask('external_test');self.app.secret_key='test-only-session-key'
        self.statements=[];self.sync_error=False;self.binding_error=False
        for endpoint,path,methods in [('index','/',['GET']),('login','/login',['POST']),('panel','/panel',['GET']),('logout','/logout',['POST'])]:
            self.app.add_url_rule(path,endpoint,lambda e=endpoint:'internal-'+e,methods=methods)
        test=self
        class Cursor:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def execute(self,query,params=()):test.statements.append((query,params))
        class Connection:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def cursor(self):return Cursor()
        class Guard:
            def __init__(self,**kwargs):pass
            def is_locked(self,*args,**kwargs):return False
            def register_failed_attempt(self,*args):pass
        class Store:
            def __init__(self,cur):pass
            def acquire_locks(self,*args,**kwargs):return []
            def release_locks(self,*args):pass
        class FakeBackend:
            def binding(self,cfg):
                if test.binding_error:raise RuntimeError('binding')
            def sync(self,cfg):
                if test.sync_error:raise RuntimeError('sync')
        portal=types.SimpleNamespace(db=Connection,csrf=lambda:'csrf',token_hash=lambda sid:'a'*64,
            LOCKOUT_MAX_FAILURES=8,LOCKOUT_WINDOW_SECONDS=900,audit=lambda *args:None)
        access=types.SimpleNamespace(LoginGuard=Guard,MySQLFailureStore=Store,MySQLUserStore=lambda cur:cur,
            validate_credentials=lambda *args:types.SimpleNamespace(ok=True,user_id=1,role_id=2))
        self.modules=patch.dict(sys.modules,{'vnrt_mt_portal':types.SimpleNamespace(app=self.app),
                                           'vnrt_portal_paso5':portal,'access':access})
        self.modules.start();self.addCleanup(self.modules.stop)
        with patch('exterior_core.configuration',return_value=CFG),patch('exterior_core.Backend',FakeBackend):
            spec=importlib.util.spec_from_file_location('portal_exterior_test',Path(__file__).with_name('portal_exterior.py'))
            self.module=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.module)
        self.client=self.app.test_client()

    def test_internal_clients_are_delegated_without_external_db_changes(self):
        response=self.client.post('/login',data={'username':'test','password':'test'},environ_base={'REMOTE_ADDR':'192.168.10.1'})
        self.assertEqual(response.data,b'internal-login');self.assertEqual(self.statements,[])

    def test_external_login_requires_verified_binding_and_enforcement(self):
        self.binding_error=True
        with patch.object(self.module,'render_template',return_value='error'):
            response=self.client.post('/login',data={'username':'test','password':'test'},environ_base={'REMOTE_ADDR':CFG['external_ip']})
        self.assertEqual(response.status_code,503)
        self.assertFalse(any('INSERT' in q for q,_ in self.statements))
        self.binding_error=False;self.sync_error=True;self.statements.clear()
        with patch.object(self.module,'render_template',return_value='error'):
            response=self.client.post('/login',data={'username':'test','password':'test'},environ_base={'REMOTE_ADDR':CFG['external_ip']})
        self.assertEqual(response.status_code,503)
        with self.client.session_transaction() as state:self.assertNotIn('expo_sid',state)
        self.assertTrue(any("state='REVOKED'" in q for q,_ in self.statements))

    def test_successful_external_login_sets_separate_session(self):
        response=self.client.post('/login',data={'username':'test','password':'test'},environ_base={'REMOTE_ADDR':CFG['external_ip']})
        self.assertEqual(response.status_code,303);self.assertEqual(response.location,'/panel')
        with self.client.session_transaction() as state:
            self.assertIn('expo_sid',state);self.assertNotIn('sid',state)
        self.assertTrue(all('UPDATE sessions ' not in q and 'INSERT INTO sessions(' not in q for q,_ in self.statements))


if __name__=='__main__':unittest.main()
