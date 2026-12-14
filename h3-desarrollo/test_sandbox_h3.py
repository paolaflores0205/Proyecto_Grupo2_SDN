import unittest
from unittest.mock import patch

import fix_sandbox_h3 as fix

SAMPLE='''abi <abi/4.0>,
profile bwrap /usr/bin/bwrap flags=(attach_disconnected) {
  allow userns,
  allow px /** -> bwrap//&unpriv_bwrap,
}
profile unpriv_bwrap flags=(attach_disconnected) {
  allow pix /** -> &unpriv_bwrap,
  audit deny capability,
}
'''


class ScopedSandbox(unittest.TestCase):
    def test_write_probe_explicitly_selects_builtin_workspace_policy(self):
        command=fix.sandbox_command('print(1)')
        self.assertEqual(command[1:5],['sandbox','-P',':workspace','--'])
        self.assertNotIn(':danger-full-access',command)
        self.assertEqual(command[-1],'print(1)')

    def test_only_private_helper_attachment_and_private_profile_names(self):
        result=fix.scoped_profile(SAMPLE)
        self.assertIn('profile sdn_codex_bwrap '+str(fix.HELPER),result)
        self.assertIn('-> sdn_codex_bwrap//&sdn_codex_unpriv_bwrap',result)
        self.assertIn('-> &sdn_codex_unpriv_bwrap',result)
        self.assertNotIn('/usr/bin/bwrap',result)
        self.assertNotIn('profile unpriv_bwrap ',result)

    def test_child_capability_denial_preserved(self):
        self.assertIn('audit deny capability,',fix.scoped_profile(SAMPLE))
        with self.assertRaisesRegex(RuntimeError,'capacidades'):
            fix.scoped_profile(SAMPLE.replace('audit deny capability,',''))

    def test_changed_ubuntu_profile_requires_review(self):
        for text in (SAMPLE.replace('abi/4.0','abi/5.0'),SAMPLE.replace('/usr/bin/bwrap','/bin/bwrap')):
            with self.subTest(text=text),self.assertRaises(RuntimeError):fix.scoped_profile(text)

    def test_non_root_rejected_before_reading_system_state(self):
        with patch.object(fix.os,'geteuid',return_value=1000),patch.object(fix,'run') as command:
            with self.assertRaises(SystemExit):fix.apply()
            command.assert_not_called()

    def test_other_host_rejected_before_preparing(self):
        with patch('sys.argv',['fix_sandbox_h3.py']),patch.object(fix.socket,'gethostname',return_value='app'),\
             patch.object(fix,'prepare') as prepare:
            with self.assertRaises(SystemExit):fix.main()
            prepare.assert_not_called()


if __name__=='__main__':unittest.main()
