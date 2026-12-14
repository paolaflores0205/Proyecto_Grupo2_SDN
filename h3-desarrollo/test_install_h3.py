"""Comprueba los rechazos previos a cambios y el aislamiento; no requiere root."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import install_h3 as setup


class InstallationGuards(unittest.TestCase):
    def test_preview_does_not_create_accounts_or_storage(self):
        manifest={'release':'test','commit':'abc'}
        with patch('sys.argv',['install_h3.py']),patch.object(setup.socket,'gethostname',return_value='h3'),\
             patch.object(setup,'inspect_stage',return_value=(manifest,Path('/unused'))),\
             patch.object(setup,'prepare_storage') as storage,patch.object(setup,'create_users') as users,\
             patch.object(setup,'write') as write,patch('sys.stdout',new_callable=io.StringIO):
            setup.main()
            storage.assert_not_called();users.assert_not_called();write.assert_not_called()

    def test_other_host_rejected_before_preparation(self):
        with patch('sys.argv',['install_h3.py','--apply']),patch.object(setup.socket,'gethostname',return_value='app'),\
             patch.object(setup,'inspect_stage') as inspect:
            with self.assertRaises(SystemExit):setup.main()
            inspect.assert_not_called()

    def test_non_root_cannot_apply(self):
        with patch('sys.argv',['install_h3.py','--apply']),patch.object(setup.socket,'gethostname',return_value='h3'),\
             patch.object(setup,'inspect_stage',return_value=({'release':'test'},Path('/unused'))),\
             patch.object(setup.os,'geteuid',return_value=1000),patch.object(setup,'network_state') as network,\
             patch('sys.stdout',new_callable=io.StringIO):
            with self.assertRaises(SystemExit):setup.main()
            network.assert_not_called()

    def test_low_disk_prevents_image_creation_and_formatting(self):
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder)/'mount';image=Path(folder)/'disk/image'
            with patch.object(setup,'BASE',base),patch.object(setup,'IMAGE',image),\
                 patch.object(setup.shutil,'disk_usage',return_value=type('Usage',(),{'free':setup.IMAGE_BYTES+setup.ROOT_RESERVE-1})()),\
                 patch.object(setup,'run') as command:
                with self.assertRaisesRegex(RuntimeError,'reserva'):setup.prepare_storage()
                self.assertFalse(image.exists());command.assert_not_called()

    def test_occupied_mountpoint_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder)/'mount';base.mkdir();sentinel=base/'existing';sentinel.write_text('keep')
            image=Path(folder)/'disk/image'
            with patch.object(setup,'BASE',base),patch.object(setup,'IMAGE',image),patch.object(setup,'run') as command:
                with self.assertRaisesRegex(RuntimeError,'vacío'):setup.prepare_storage()
                self.assertEqual(sentinel.read_text(),'keep');self.assertFalse(image.exists());command.assert_not_called()

    def test_archive_path_cannot_leave_staging(self):
        with tempfile.TemporaryDirectory() as folder:
            stage=Path(folder)
            (stage/'manifest.json').write_text(json.dumps({'image_bytes':setup.IMAGE_BYTES,
                'root_reserve':setup.ROOT_RESERVE,'archive':'../other.tar.gz'}))
            with patch.object(setup,'STAGE',stage):
                with self.assertRaisesRegex(RuntimeError,'Ruta'):setup.inspect_stage()

    def test_network_comparison_ignores_order_and_lifetime(self):
        addresses=[{'ifname':'ens4','addr_info':[{'family':'inet','local':'192.168.10.3','prefixlen':24,'valid_life_time':100}]}]
        routes=[{'dst':'default','gateway':'192.168.0.1','dev':'ens3'},{'dst':'192.168.10.0/24','dev':'ens4'}]
        with patch.object(setup,'run',side_effect=[json.dumps(addresses),json.dumps(routes)]):first=setup.network_state()
        addresses[0]['addr_info'][0]['valid_life_time']=99
        with patch.object(setup,'run',side_effect=[json.dumps(addresses),json.dumps(list(reversed(routes)))]):second=setup.network_state()
        self.assertEqual(first,second)
        addresses[0]['addr_info'][0]['local']='192.168.10.9'
        with patch.object(setup,'run',side_effect=[json.dumps(addresses),json.dumps(routes)]):third=setup.network_state()
        self.assertNotEqual(first,third)

    def test_resource_limits_do_not_target_original_ubuntu_user(self):
        self.assertNotIn('ubuntu',[name for name,_ in setup.USERS])
        self.assertIn('CPUQuota=15%',setup.LIMITS);self.assertIn('MemoryMax=480M',setup.LIMITS)
        self.assertNotIn('user-1000',str(setup.slice_path(1001)))
        self.assertIn('workspace-write',setup.CONFIG)


if __name__=='__main__':unittest.main()
