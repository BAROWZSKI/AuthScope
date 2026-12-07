import json
import subprocess
import sys
import time
import unittest
from pathlib import Path
from urllib.request import urlopen
from urllib.error import HTTPError

from authscope.services.api_engine import (candidate_ids, validate_url, templates_from_har,
                                           run_authorization_test, run_lab_mass_assignment)

PROJECT = {'scope_host':'127.0.0.1','include_subdomains':0,'lab_mode':1}
LAB_URL='http://127.0.0.1:8765'


class APIEngineUnit(unittest.TestCase):
    def test_scope_and_ssrf_protection(self):
        self.assertEqual(validate_url(LAB_URL+'/api/orders/101',PROJECT),LAB_URL+'/api/orders/101')
        for url in ['http://evil.example/api/orders/101', 'file:///etc/passwd',
                    'http://127.0.0.1:3333/api/orders/101','http://user:pass@127.0.0.1:8765/',
                    'http://127.0.0.1:8765/?token=secret']:
            with self.subTest(url=url), self.assertRaises(ValueError):validate_url(url,PROJECT)
        public={'scope_host':'example.com','include_subdomains':0,'lab_mode':0}
        with self.assertRaises(ValueError):validate_url('http://example.com/api',public,require_network=True)
        with self.assertRaises(ValueError):validate_url('http://127.0.0.1:8765/api',public)

    def test_identifier_analysis(self):
        hits=candidate_ids(LAB_URL+'/api/orders/101?invoiceId=40', '{"owner_id":2}')
        self.assertTrue(any('101' in h for h in hits))
        self.assertTrue(any('invoiceId' in h for h in hits))
        self.assertTrue(any('owner_id' in h for h in hits))

    def test_har_strips_secrets(self):
        sample={'log':{'entries':[{'request':{'method':'GET','url':LAB_URL+'/api/orders/101?foo=bar&token=secret','headers':[{'name':'Authorization','value':'Bearer secret'}]}}]}}
        templates, count=templates_from_har(json.dumps(sample).encode(),PROJECT)
        self.assertEqual(count,1)
        self.assertEqual(templates[0]['url'],LAB_URL+'/api/orders/101')
        self.assertNotIn('secret',json.dumps(templates))
        self.assertNotIn('foo',json.dumps(templates))
        sample['log']['entries'][0]['request']['url'] = LAB_URL+'/api/reset/token123456'
        stripped, _=templates_from_har(json.dumps(sample).encode(),PROJECT)
        self.assertNotIn('token123456',json.dumps(stripped))


class APIEngineLiveLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script=Path(__file__).resolve().parents[1]/'samples'/'unsafe_api_lab.py'
        cls.lab=subprocess.Popen([sys.executable,str(script)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for attempt in range(40):
            try:
                urlopen(LAB_URL+'/api/profile',timeout=.15)
                break
            except HTTPError:
                break  # 401 is expected from the unauthenticated fixture
            except Exception:
                time.sleep(.08)
        else:
            cls.lab.terminate()
            raise RuntimeError('Local fixture did not start')

    @classmethod
    def tearDownClass(cls):
        cls.lab.terminate()
        cls.lab.wait(timeout=3)

    def runcheck(self,kind,path,token_a,token_b='',expected_fields=''):
        return run_authorization_test(kind,PROJECT,{'url':LAB_URL+path,'method':'GET'},
                   token_a=token_a,token_b=token_b,expected_fields=expected_fields)

    def test_bola_positive_and_negative(self):
        r=self.runcheck('bola','/api/orders/101','lab-alice','lab-bob')
        self.assertEqual(r['verdict'],'potential')
        self.assertEqual(r['candidate']['status'],200)
        safe=self.runcheck('bola','/api/secure-orders/101','lab-alice','lab-bob')
        self.assertEqual(safe['verdict'],'denied')
        self.assertEqual(safe['candidate']['status'],403)

    def test_bfla_positive_and_negative(self):
        r=self.runcheck('bfla','/api/admin/users','lab-admin','lab-alice')
        self.assertEqual(r['verdict'],'potential')
        safe=self.runcheck('bfla','/api/secure-admin/users','lab-admin','lab-alice')
        self.assertEqual(safe['verdict'],'denied')
        self.assertEqual(safe['candidate']['status'],403)

    def test_bopla_read_and_no_field(self):
        r=self.runcheck('bopla_read','/api/profile','lab-alice',expected_fields='internal_score')
        self.assertEqual(r['verdict'],'potential')
        r2=self.runcheck('bopla_read','/api/profile','lab-alice',expected_fields='nonexistent')
        self.assertEqual(r2['verdict'],'not_observed')

    def test_lab_write_and_restore(self):
        r=run_lab_mass_assignment(PROJECT,token='lab-alice')
        self.assertEqual(r['verdict'],'potential')
        after=self.runcheck('replay','/api/profile','lab-alice')
        self.assertIn('"role": "user"',after['baseline']['redacted_preview'])

    def test_same_identity_is_rejected(self):
        with self.assertRaises(ValueError):
            self.runcheck('bola','/api/orders/101','lab-alice','lab-alice')

    def test_baseline_rejected(self):
        r=self.runcheck('bola','/api/orders/101','invalid-token','lab-bob')
        self.assertEqual(r['verdict'],'inconclusive')


if __name__=='__main__':unittest.main()
