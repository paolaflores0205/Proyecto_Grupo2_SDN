import json
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which('node'),'Node is used only for UI state tests')
class ViewStateTests(unittest.TestCase):
    def test_alert_text_is_escaped_before_html_rendering(self):
        source=Path(__file__).with_name('lab.html').read_text(encoding='utf-8')
        escape='const escapeR5='+source.split('const escapeR5=',1)[1].split('\nfunction r5View',1)[0]
        sample='<img src=x onerror="alert(1)">&'
        driver=escape+'\nconsole.log(JSON.stringify(escapeR5('+json.dumps(sample)+')));'
        result=subprocess.run(['node','-e',driver],capture_output=True,text=True,check=True)
        rendered=json.loads(result.stdout)
        self.assertNotIn('<',rendered)
        self.assertIn('&lt;img',rendered)
        self.assertIn('&quot;',rendered)

    def test_block_badge_requires_fresh_r5_and_both_real_drops(self):
        source=Path(__file__).with_name('lab.html').read_text(encoding='utf-8')
        function='function r5View(){'+source.split('function r5View(){',1)[1].split('\nfunction r5Inspector',1)[0]
        base={'at':1000,'alerts':[],'r5':{'blocks_ok':True,'flows_ok':True,
            'blocks':[{'ip':'203.0.113.70','expires_at':1060}],
            'flows':[{'ip':'203.0.113.70','direction':'in','remaining':60},
                     {'ip':'203.0.113.70','direction':'out','remaining':60}]}}
        fixtures=[]
        def case(change):
            data=json.loads(json.dumps(base));change(data);fixtures.append(data)
        case(lambda d:None)
        case(lambda d:d['r5']['flows'].pop())
        case(lambda d:d.update(at=950))
        case(lambda d:d['r5']['blocks'][0].update(expires_at=1000))
        case(lambda d:d['r5'].update(flows_ok=False))
        case(lambda d:d['r5'].update(blocks=[]))
        driver="let r5Data;const $=()=>({value:'203.0.113.70'});Date.now=()=>1001000;"+function+"\nconsole.log(JSON.stringify("+json.dumps(fixtures)+".map(data=>{r5Data=data;return r5View().blocked})));"
        result=subprocess.run(['node','-e',driver],capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(result.stdout),[True,False,False,False,False,False])


if __name__=='__main__':unittest.main()
