import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import stand
from windows_session import ProcessGroup, keep_awake


class SupervisorTests(unittest.TestCase):
    def test_crashed_python_is_cleaned_before_a_replacement_is_started(self):
        with tempfile.TemporaryDirectory() as folder, \
             patch.object(stand, 'RUNTIME', Path(folder)), \
             patch.object(stand, 'ProcessGroup') as groups, \
             patch.object(stand.subprocess, 'Popen') as launch:
            first, second = Mock(), Mock()
            first.poll.return_value=17
            second.poll.return_value=None
            launch.side_effect=[first, second]
            old_group, new_group=Mock(), Mock()
            groups.side_effect=[old_group, new_group]
            child=stand.Child('test', [sys.executable, '-B', __file__])
            child.tick(10)
            child.tick(11)
            old_group.close.assert_called_once()
            child.tick(12)
            self.assertEqual(launch.call_count, 1)
            child.tick(13)
            self.assertEqual(launch.call_count, 2)
            new_group.attach.assert_called_once_with(second.pid)

    def test_failed_start_is_retried_without_a_tight_loop(self):
        with patch.object(stand, 'ProcessGroup', side_effect=OSError('test failure')) as group:
            child=stand.Child('test', [sys.executable, '-B', __file__])
            child.tick(10);child.tick(11)
            self.assertEqual(group.call_count, 1)
            child.tick(12)
            self.assertEqual(group.call_count, 2)


@unittest.skipUnless(sys.platform=='win32', 'Windows session integration')
class WindowsSessionTests(unittest.TestCase):
    def test_process_group_also_removes_descendants(self):
        with tempfile.TemporaryDirectory() as folder:
            marker=Path(folder)/'descendant.json'
            grandchild=("import socket,json,time;from pathlib import Path;"
                        "s=socket.socket();s.bind(('127.0.0.1',0));s.listen();"
                        f"Path({str(marker)!r}).write_text(json.dumps(s.getsockname()));time.sleep(30)")
            child_code=("import subprocess,sys,time;time.sleep(.3);"
                        f"subprocess.Popen([sys.executable,'-c',{grandchild!r}]);time.sleep(30)")
            group=ProcessGroup()
            child=subprocess.Popen([sys.executable,'-c',child_code],
                creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            try:
                group.attach(child.pid)
                deadline=time.monotonic()+5
                while not marker.exists() and time.monotonic()<deadline:time.sleep(.05)
                self.assertTrue(marker.exists(), 'Descendant did not start')
                address=json.loads(marker.read_text())
                with socket.create_connection(tuple(address),timeout=1):pass
                group.close()
                child.wait(timeout=5)
                deadline=time.monotonic()+3
                while time.monotonic()<deadline:
                    with socket.socket() as probe:
                        probe.settimeout(.2)
                        if probe.connect_ex(tuple(address)) != 0:break
                    time.sleep(.05)
                else:self.fail('Descendant listener remained alive after job closure')
            finally:
                group.close()
                if child.poll() is None:child.kill();child.wait()

    def test_keep_awake_request_can_be_released(self):
        try:keep_awake(True)
        finally:keep_awake(False)


if __name__=='__main__':unittest.main()
