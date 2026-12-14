"""Abrir el panel reutiliza la instancia actual, sin revivir el protocolo viejo."""
import io
import json
import unittest
from unittest.mock import Mock,patch

import orkestra_lab_runner as runner
from sala_movil import VERSION


class LaunchTests(unittest.TestCase):
    def test_open_current_panel_does_not_start_a_duplicate_instance(self):
        opener=Mock()
        opener.open.side_effect=lambda *a,**k:io.BytesIO(json.dumps({'version':VERSION}).encode())
        with patch.object(runner.urllib.request,'build_opener',return_value=opener),\
             patch('webbrowser.open') as browser,patch.object(runner,'PresenterServer') as server:
            runner.launch(True,58605)
            browser.assert_called_once_with('http://127.0.0.1:58605/')
            server.assert_not_called()

    def test_normal_shortcut_prefers_the_running_stand(self):
        opener = Mock()
        opener.open.return_value = io.BytesIO(json.dumps({'version': VERSION}).encode())
        with patch.object(runner.urllib.request, 'build_opener', return_value=opener), \
             patch('webbrowser.open') as browser, patch.object(runner, 'PresenterServer') as server:
            runner.launch(open_browser=True)
            opener.open.assert_called_once_with('http://127.0.0.1:58605/expo/status', timeout=1)
            browser.assert_called_once_with('http://127.0.0.1:58605/')
            server.assert_not_called()

    def test_old_panel_is_not_reused_for_distributed_reservations(self):
        opener=Mock()
        opener.open.side_effect=lambda *a,**k:io.BytesIO(b'{"version":"orkestra-sala-4"}')
        with patch.object(runner.urllib.request,'build_opener',return_value=opener),\
             patch('webbrowser.open') as browser,patch.object(runner,'PresenterServer',side_effect=OSError('occupied')):
            with self.assertRaises(SystemExit):runner.launch(True,58605)
            browser.assert_not_called()


if __name__=='__main__':unittest.main()
