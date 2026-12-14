import subprocess
import unittest
from unittest.mock import Mock, patch

import tunel_vnrt


class TunnelTests(unittest.TestCase):
    def test_disconnect_retries_with_bounded_backoff(self):
        tunnel=Mock()
        tunnel.wait.return_value=255
        tunnel.poll.return_value=255
        with patch('tunel_vnrt.subprocess.Popen',return_value=tunnel) as start, \
             patch('tunel_vnrt.time.sleep',side_effect=[None,None,KeyboardInterrupt]) as pause:
            with self.assertRaises(KeyboardInterrupt):tunel_vnrt.supervise()
        self.assertEqual(start.call_count,3)
        self.assertEqual([call.args[0] for call in pause.call_args_list],[2,4,8])

    def test_interrupt_cleans_up_without_reconnecting(self):
        tunnel=Mock()
        tunnel.wait.side_effect=[KeyboardInterrupt,0]
        tunnel.poll.return_value=None
        with patch('tunel_vnrt.subprocess.Popen',return_value=tunnel), \
             patch('tunel_vnrt.time.sleep') as pause:
            with self.assertRaises(KeyboardInterrupt):tunel_vnrt.supervise()
        tunnel.terminate.assert_called_once()
        pause.assert_not_called()

    def test_missing_ssh_fails_without_an_endless_retry(self):
        with patch('tunel_vnrt.subprocess.Popen',side_effect=FileNotFoundError), \
             patch('tunel_vnrt.time.sleep') as pause:
            with self.assertRaises(SystemExit):tunel_vnrt.supervise()
        pause.assert_not_called()


if __name__=='__main__':unittest.main()
