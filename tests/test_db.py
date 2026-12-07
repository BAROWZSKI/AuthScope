import tempfile
import unittest
from pathlib import Path
from authscope.models import SCHEMA
from authscope.services.jobs import connect, claim_next, set_status

class DBTest(unittest.TestCase):
 def test_job_queue_and_checklist(self):
  with tempfile.TemporaryDirectory() as tmp:
   db=connect(str(Path(tmp)/'db.sqlite'))
   db.executescript(SCHEMA)
   db.execute("INSERT INTO projects(name,scope_host) VALUES('Demo','example.com')")
   db.execute("INSERT INTO jobs(project_id,tool,target,settings_json,command_preview) VALUES(1,'subfinder','example.com','{}','subfinder -d example.com')")
   db.commit()
   job=claim_next(db)
   self.assertEqual(job['id'],1)
   self.assertEqual(db.execute("SELECT status FROM jobs").fetchone()[0],'running')
   set_status(db,job['id'],'done',count=5)
   self.assertEqual(db.execute("SELECT result_count FROM jobs").fetchone()[0],5)
   db.close()

if __name__=='__main__':unittest.main()
