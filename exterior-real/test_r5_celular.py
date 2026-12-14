import ipaddress
from pathlib import Path
import socket
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

from install_exterior import gateway_rules
from install_r5_celular import gateway_text, ids_text, RULE_PATH
from r5_celular import Handler, Server, request_target, route_code, remote, test_flow_matches


class R5PhoneTests(unittest.TestCase):
    def test_http_lease_can_be_900_seconds_but_not_permanent_or_a_drop(self):
        expected={'priority':'2600','hard_timeout':'900','actions':'output=1','in_port':'3','eth_type':'0x0800',
                  'ip_proto':'6','ipv4_src':'203.0.113.70/32','tcp_dst':'8080'}
        actual={'priority':'2600','hardTimeoutSec':900,'tableId':'0x0',
                'match':{k:v for k,v in expected.items() if k not in ('priority','hard_timeout','actions')},
                'instructions':{'instruction_apply_actions':{'actions':'output=1'}}}
        self.assertTrue(test_flow_matches(expected,actual))
        for timeout in (0,901):
            self.assertFalse(test_flow_matches(expected,dict(actual,hardTimeoutSec=timeout)))
        self.assertFalse(test_flow_matches(expected,dict(actual,instructions={})))

    def test_remote_python_is_encoded_as_utf8_on_windows(self):
        result=types.SimpleNamespace(returncode=0,stdout='conexión correcta',stderr='')
        code="print('conexión')"
        with patch('r5_celular.subprocess.run',return_value=result) as execute:
            self.assertEqual(remote(code),'conexión correcta')
        self.assertEqual(execute.call_args.kwargs['encoding'],'utf-8')
        self.assertEqual(execute.call_args.kwargs['input'],code)

    def test_gateway_keeps_four_services_and_adds_one_fixed_http_destination(self):
        previous=gateway_rules()
        extended=gateway_text(previous,1000)
        self.assertEqual(extended.count('dnat to'),5)
        self.assertIn('tcp dport 65104 ct mark set 0x47525770 dnat to 192.168.10.101:8080',extended)
        for line in previous.splitlines():self.assertIn(line,extended)
        self.assertEqual(gateway_text(extended,1000),extended)
        self.assertEqual(extended.count('snat to 203.0.113.70'),1)
        with self.assertRaises(RuntimeError):gateway_text(previous+'# changed',1000)

    def test_ids_addition_keeps_original_rules_and_is_idempotent(self):
        previous='prefix: value\nrule-files:\n  - suricata.rules\nother: true\n'
        changed=ids_text(previous)
        self.assertIn('  - suricata.rules\nother: true',changed)
        self.assertEqual(changed.count(str(RULE_PATH)),1)
        self.assertEqual(ids_text(changed),changed)
        with self.assertRaises(RuntimeError):ids_text('rule-files: []')

    def test_marker_is_scoped_to_phone_identity_and_only_test_http(self):
        rule=Path(__file__).with_name('r5_celular.rules').read_text()
        self.assertIn('203.0.113.70 any -> 192.168.10.101 8080',rule)
        self.assertIn('content:"/g2-r5-phone"; startswith; endswith;',rule)
        self.assertIn('priority:1;',rule)
        self.assertNotIn('443',rule)

    def test_browser_can_only_request_fixed_get_paths(self):
        for path in ('/','/g2-normal','/g2-r5-phone'):
            self.assertEqual(request_target(('GET '+path+' HTTP/1.1\r\n').encode()),path)
        for line in (b'POST /g2-r5-phone HTTP/1.1\r\n',b'GET http://example.com/ HTTP/1.1\r\n',
                     b'GET /etc/passwd HTTP/1.1\r\n',b'GET /g2-r5-phone?x=1 HTTP/1.1\r\n',b'broken'):
            self.assertIsNone(request_target(line))

    def test_local_homepage_never_sends_the_marker(self):
        with Server(('127.0.0.1',0),Handler) as server:
            server.client_ip='127.0.0.1';server.deadline=time.monotonic()+30
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                with socket.create_connection(server.server_address,timeout=2) as client:
                    with patch('r5_celular.socket.create_connection') as upstream:
                        client.sendall(b'GET / HTTP/1.1\r\nHost: test\r\n\r\n')
                        received=client.recv(12000)
                        self.assertIn(b'200 OK',received)
                        self.assertIn(b"credentials:'omit'",received)
                        self.assertIn(b"cache:'no-store'",received)
                        upstream.assert_not_called()
            finally:server.shutdown()

    def test_flow_code_has_own_prefix_lease_and_no_r5_admin_mutations(self):
        code=route_code(900)
        compile(code,'remote-test','exec')
        self.assertIn("prefix='g2-r5-phone-'",code)
        self.assertIn("'h5',8080,'r5-phone',2600,900",code)
        self.assertNotIn('/r5/events',code)
        self.assertNotIn('/r5/blocks/',code)
        self.assertNotIn('32000',code)


if __name__=='__main__':unittest.main()
