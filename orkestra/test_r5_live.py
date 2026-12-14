from datetime import datetime,timezone
import http.client
import json
import threading
import time
import unittest
from unittest.mock import Mock,patch

from r5_live import APP_READ,IDS_READ,Monitor,project_alerts,project_app


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.now=time.time()
        self.at=datetime.fromtimestamp(self.now,timezone.utc).isoformat()

    def test_alert_projection_excludes_payloads_internal_traffic_and_old_events(self):
        alert={'timestamp':self.at,'src_ip':'203.0.113.70','dest_ip':'192.168.10.101','dest_port':8080,
               'sid':1000070,'signature':'test','severity':1,'payload':'secret','http':{'cookie':'secret'}}
        internal=dict(alert,src_ip='192.168.10.3')
        old=dict(alert,timestamp='2026-01-01T00:00:00+00:00')
        projected=project_alerts({'alerts':[alert,internal,old]},self.now)
        self.assertEqual(len(projected),1)
        self.assertEqual(projected[0]['sid'],1000070)
        self.assertNotIn('secret',json.dumps(projected))

    def test_drop_projection_rejects_forwarding_wrong_priority_and_expired_rules(self):
        base={'priority':32000,'tableId':'0x0','hardTimeoutSec':60,'durationSeconds':10,'packetCount':4,
              'instructions':{},'match':{'ipv4_src':'203.0.113.70','in_port':3}}
        forward=dict(base,instructions={'instruction_apply_actions':{'actions':'output=1'}})
        wrong=dict(base,priority=2600)
        expired=dict(base,durationSeconds=60)
        result=project_app({'health':{},'flows':[base,forward,wrong,expired],'blocks':[],'incidents':[]},self.now)
        self.assertEqual(result['flows'],[{'ip':'203.0.113.70','direction':'in','packets':4,'remaining':50,'priority':32000}])

    def test_missing_sources_remain_unknown_instead_of_reporting_no_blocks(self):
        result=project_app({},self.now)
        self.assertFalse(result['blocks_ok']);self.assertFalse(result['flows_ok'])
        valid=project_app({'health':{},'blocks':[],'flows':[],'incidents':[]},self.now)
        self.assertTrue(valid['blocks_ok']);self.assertTrue(valid['flows_ok'])

    def test_log_decision_never_becomes_an_installed_block(self):
        row={'decided_at':self.at,'event_at':self.at,'src_ip':'203.0.113.70','dest_ip':'192.168.10.10',
             'external_ip':'203.0.113.70','action':'LOG','signature_id':2260001,'severity':3,'rules':[],
             'password':'secret','reason':'Only logged'}
        result=project_app({'health':{},'blocks':[],'incidents':[row],'flows':[]},self.now)
        self.assertEqual(result['decisions'][0]['action'],'LOG')
        self.assertIsNone(result['decisions'][0]['installed_at'])
        self.assertNotIn('password',json.dumps(result))

    def test_monitor_is_lazy_and_source_failure_does_not_claim_success(self):
        reader=Mock(side_effect=lambda host,code:{'ok':True,'alerts':[]} if host.endswith('.30') else {})
        monitor=Monitor(reader=reader)
        reader.assert_not_called()
        monitor.refresh()
        self.assertTrue(monitor.cache['suricata_ok'])
        self.assertFalse(monitor.cache['r5']['blocks_ok'])
        reader.side_effect=RuntimeError('offline')
        monitor.refresh()
        self.assertFalse(monitor.cache['suricata_ok'])

    def test_remote_scripts_are_read_only_and_compile(self):
        for code in (APP_READ,IDS_READ):
            compile(code,'readonly-remote','exec')
            self.assertNotIn('/r5/events',code)
            self.assertNotIn('POST',code)
            self.assertNotIn('DELETE',code)
            self.assertNotIn('write_text',code)


class EndpointTests(unittest.TestCase):
    def test_new_endpoint_is_only_available_on_presenter_host(self):
        import orkestra_lab_runner as runner
        monitor=Mock();monitor.read.return_value={'at':123,'alerts':[],'r5':{}}
        server=runner.PresenterServer(('127.0.0.1',0),runner.LabHandler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            with patch.object(runner,'R5_MONITOR',monitor):
                host,port=server.server_address
                connection=http.client.HTTPConnection(host,port,timeout=2)
                connection.request('GET','/api/r5')
                response=connection.getresponse()
                self.assertEqual(response.status,200)
                self.assertEqual(json.loads(response.read())['at'],123)
                connection.close()
                connection=http.client.HTTPConnection(host,port,timeout=2)
                connection.request('GET','/api/r5',headers={'Host':'outside.example'})
                response=connection.getresponse();response.read()
                self.assertEqual(response.status,403)
                connection.close()
                self.assertEqual(monitor.read.call_count,1)
        finally:server.shutdown();server.server_close()


if __name__=='__main__':unittest.main()
