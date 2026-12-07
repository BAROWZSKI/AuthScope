import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from authscope.models import SCHEMA
from authscope.services.jobs import connect, worker_loop

class WorkerTest(unittest.TestCase):
 def test_subfinder_fake_binary_end_to_end(self):
  with tempfile.TemporaryDirectory() as td:
   script=Path(td)/'subfinder'
   script.write_text('#!/usr/bin/env python3\nimport json\nfor host in ("api.example.com", "outside.bad.example.net", "api.example.com"):\n print(json.dumps({"host":host,"sources":["crtsh"]}),flush=True)\n')
   script.chmod(0o755)
   path=str(Path(td)/'jobs.sqlite')
   db=connect(path)
   db.executescript(SCHEMA)
   db.execute("INSERT INTO projects(name,scope_host,include_subdomains) VALUES('demo','example.com',1)")
   db.execute("INSERT INTO jobs(project_id,tool,target,settings_json,command_preview) VALUES(1,'subfinder','example.com',?,?)",(json.dumps({"rate":2,"timeout":4,"collect_sources":True}),"demo"))
   db.commit(); db.close()
   with patch.dict(os.environ, {"PATH":td+os.pathsep+os.environ.get('PATH','')}):
    worker_loop(path,once=True)
   db=connect(path)
   job=db.execute('SELECT status,result_count,error_text FROM jobs').fetchone()
   self.assertEqual(job['status'],'done', job['error_text'])
   self.assertEqual(job['result_count'],1)
   self.assertEqual(db.execute('SELECT value FROM findings').fetchone()['value'],'api.example.com')
   db.close()

if __name__=='__main__':unittest.main()
