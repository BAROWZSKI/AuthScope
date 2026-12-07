import tempfile
import unittest
from pathlib import Path
try:
    from authscope import create_app
    from flask import session
except ImportError:
    create_app = None

@unittest.skipIf(create_app is None, 'Flask not installed in this test environment')
class WebSmoke(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory()
  self.app=create_app({'TESTING':True,'DATABASE_PATH':str(Path(self.temp.name)/'web.db')})
  self.client=self.app.test_client()
 def tearDown(self): self.temp.cleanup()
 def csrf(self):
  with self.client.session_transaction() as sess:
   token=sess.get('csrf_token')
   if not token:
    self.client.get('/')
    with self.client.session_transaction() as sess: token=sess['csrf_token']
  return token
 def test_landing_and_project(self):
  self.assertEqual(self.client.get('/').status_code,200)
  self.assertEqual(self.client.get('/projects').status_code,200)
  response=self.client.post('/projects',data={'csrf_token':self.csrf(),'name':'Example','scope':'example.com','include_subdomains':'on'},follow_redirects=True)
  self.assertEqual(response.status_code,200)
  self.assertIn(b'Recon',response.data)
  self.assertEqual(self.client.get('/api-testing').status_code,200)
 def test_csrf(self):
  self.assertEqual(self.client.post('/projects',data={'name':'x','scope':'example.com'}).status_code,400)

if __name__=='__main__': unittest.main()
