"""Dos salas independientes compiten por los mismos registros de los hosts."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from navegador_movil import Browsers
from navegador_remoto import SSHBrowser
from reservas_host import HostBusy, HostReservation, LeaseLost
from unittest.mock import patch


class SharedPoolsTests(unittest.TestCase):
    def setUp(self):
        self.storage = tempfile.TemporaryDirectory()
        self.addCleanup(self.storage.cleanup)
        self.now = 1000
        self.locks = {host: threading.Lock() for host in ('h1', 'h2', 'h3')}
        self.records = {}
        for host in self.locks:
            directory = Path(self.storage.name) / host
            directory.mkdir()
            self.records[host] = HostReservation(directory, clock=lambda: self.now)

        def transport(host, lease, operation, **fields):
            with self.locks[host]:
                record = self.records[host]
                if operation in ('prepare', 'desktop_claim'):
                    kind = 'mobile' if operation == 'prepare' else 'desktop'
                    if record.claim(lease, kind) == 'busy':
                        raise HostBusy()
                    record.ready(lease)
                    return {'clean': True}
                if operation == 'release':
                    return {'clean': True, 'released': record.release(lease)}
                if not record.renew(lease):
                    raise LeaseLost()
                return {'touched': True} if operation == 'touch' else {'http_code': 200}

        self.a = Browsers(transport, clock=lambda: self.now)
        self.b = Browsers(transport, clock=lambda: self.now)

    def test_two_laptops_claim_different_hosts_even_with_same_local_visitor_name(self):
        gate = threading.Barrier(2)

        def claim(pool):
            gate.wait(timeout=5)
            return pool.request('visitor', 'claim', {})

        with ThreadPoolExecutor(max_workers=2) as executor:
            jobs = [executor.submit(claim, pool) for pool in (self.a, self.b)]
            answers = [job.result(timeout=10) for job in jobs]
        self.assertTrue(all(status == 200 for status, _ in answers))
        self.assertEqual({data['browser']['host'] for _, data in answers}, {'H1', 'H2'})

    def test_global_capacity_three_and_reuse_after_release(self):
        self.assertEqual(self.a.request('a', 'claim', {})[1]['browser']['host'], 'H1')
        self.assertEqual(self.b.request('b', 'claim', {})[1]['browser']['host'], 'H2')
        self.assertEqual(self.a.request('c', 'claim', {})[1]['browser']['host'], 'H3')
        self.assertEqual(self.b.request('d', 'claim', {})[0], 409)
        self.assertEqual(self.a.request('a', 'release', {})[0], 200)
        self.now += 6
        self.assertEqual(self.b.request('d', 'claim', {})[1]['browser']['host'], 'H1')

    def test_late_cleanup_cannot_release_other_laptop_new_turn(self):
        self.a.request('a', 'claim', {})
        self.now += 91
        self.assertEqual(self.b.request('b', 'claim', {})[1]['browser']['host'], 'H1')
        owner = self.records['h1'].owner.read_text()
        self.a.maintenance()
        self.assertEqual(self.records['h1'].owner.read_text(), owner)
        self.assertEqual(self.b.request('b', 'fetch', {'target': 'portal'})[0], 200)

    def test_stale_foreground_request_frees_only_its_local_seat(self):
        self.a.request('a', 'claim', {})
        self.now += 80
        self.a.request('a', 'touch', {})
        self.now += 11  # Simulate loss of the old runner's renewal connection.
        self.b.request('b', 'claim', {})
        self.assertEqual(self.a.request('a', 'fetch', {'target': 'portal'})[0], 409)
        self.assertIsNone(self.a.status('a')['host'])
        self.assertEqual(self.b.request('b', 'fetch', {'target': 'portal'})[0], 200)

    def test_background_renewal_preserves_active_turn_without_extending_five_minutes(self):
        self.a.request('a', 'claim', {})
        for _ in range(4):
            self.now += 20
            self.a.request('a', 'touch', {})
            self.a.maintenance()
        self.now += 20
        self.assertEqual(self.b.request('b', 'claim', {})[1]['browser']['host'], 'H2')
        self.assertEqual(self.records['h1'].read()['end'], 1300)
        self.now = 1300
        self.assertFalse(self.records['h1'].renew(self.records['h1'].owner.read_text()))

    def test_presenter_and_other_laptop_mobile_cannot_use_same_host(self):
        with self.a.desktop('h1'):
            self.assertEqual(self.b.request('b', 'claim', {})[1]['browser']['host'], 'H2')
        self.a.request('a', 'claim', {})
        self.now += 6
        with self.assertRaises(RuntimeError):
            with self.b.desktop('h1'):
                self.fail('No debe usar el host reservado en la otra laptop.')

    def test_old_owner_without_metadata_is_not_stolen_during_legacy_turn(self):
        record = self.records['h1']
        record.owner.write_text('a' * 32)
        os.utime(record.owner, (self.now, self.now))
        self.assertEqual(record.claim('b' * 32), 'busy')
        self.now += 301
        self.assertEqual(record.claim('b' * 32), 'prepare')


class TransportReplyTests(unittest.TestCase):
    def test_busy_and_lost_are_distinct_from_ssh_connection_errors(self):
        for payload, exception in (({'error': 'host_busy'}, HostBusy), ({'error': 'lease_lost'}, LeaseLost)):
            with self.subTest(payload=payload), patch('navegador_remoto.subprocess.run', return_value=
                    subprocess.CompletedProcess([], 0, json.dumps(payload).encode(), b'')):
                with self.assertRaises(exception):SSHBrowser()('h1', 'a'*32, 'prepare')

    def test_renewal_reply_has_no_page_or_campus_http_request(self):
        with patch('navegador_remoto.subprocess.run', return_value=
                subprocess.CompletedProcess([], 0, b'{"touched":true}', b'')):
            self.assertEqual(SSHBrowser()('h1', 'a'*32, 'touch'), {'touched': True})


@unittest.skipUnless(os.name == 'posix', 'The VNRT hosts enforce reservations with Unix flock.')
class ProcessLockTests(unittest.TestCase):
    def test_separate_processes_share_a_single_host_reservation(self):
        code='''import fcntl,sys,time
from pathlib import Path
from reservas_host import HostReservation
root=Path(sys.argv[1]);lease=sys.argv[2]
(root/('ready-'+lease)).touch()
deadline=time.monotonic()+10
while not (root/'start').exists():
    if time.monotonic()>deadline:raise RuntimeError('start timeout')
    time.sleep(.01)
with (root/'lock').open('a') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX)
    record=HostReservation(root)
    result=record.claim(lease)
    if result!='busy':record.ready(lease)
    print(result)
'''
        import time
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            processes=[subprocess.Popen([sys.executable,'-c',code,folder,char*32],
                         cwd=Path(__file__).parent,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                       for char in ('a','b')]
            try:
                deadline=time.monotonic()+10
                while len(list(root.glob('ready-*')))!=2:
                    if time.monotonic()>deadline:self.fail('Children did not reach the start barrier.')
                    time.sleep(.01)
                (root/'start').touch()
                answers=[process.communicate(timeout=15) for process in processes]
                for process,(_,error) in zip(processes,answers):self.assertEqual(process.returncode,0,error)
                self.assertEqual(sorted(out.strip() for out,_ in answers),['busy','prepare'])
            finally:
                for process in processes:
                    if process.poll() is None:process.kill()
                    process.wait(timeout=5)


if __name__ == '__main__':unittest.main()
