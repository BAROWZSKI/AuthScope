import unittest
from authscope.services.tools import build_command, defaults
from authscope.services.results import parse_line
from authscope.services.checklist import STEPS
from authscope.services.security import normalize_target

PROJECT={"scope_host":"example.com", "include_subdomains":1, "lab_mode":0}

class TestCommands(unittest.TestCase):
 def test_subfinder_defaults_and_unchecked(self):
  target,cmd=build_command("subfinder",PROJECT,"example.com",defaults("subfinder"))
  self.assertEqual(target,"example.com")
  self.assertIn("-cs",cmd)
  self.assertNotIn("-all",cmd)
  self.assertNotIn("-recursive",cmd)
  changed=defaults("subfinder")|{"collect_sources":False,"all_sources":True}
  _,cmd=build_command("subfinder",PROJECT,"example.com",changed)
  self.assertNotIn("-cs",cmd)
  self.assertIn("-all",cmd)
 def test_katana_scope_and_flags(self):
  _,cmd=build_command("katana",PROJECT,"https://api.example.com",defaults("katana"))
  self.assertIn("-jc",cmd)
  self.assertIn("-cs",cmd)
  self.assertNotIn("-fx",cmd)
  self.assertNotIn("-iqp",cmd)
  self.assertNotIn("-ns",cmd)
 def test_nuclei_constrained(self):
  _,cmd=build_command("nuclei",PROJECT,"https://example.com",defaults("nuclei"))
  self.assertIn("tech",cmd)
  self.assertIn("-ni",cmd)
  self.assertIn("-dr",cmd)
  self.assertNotIn("cve",cmd)
 def test_dirsearch_extensions(self):
  _,cmd=build_command("dirsearch",PROJECT,"https://example.com",defaults("dirsearch"))
  self.assertEqual(cmd[cmd.index("-e")+1],"php,html,js")
  self.assertNotIn("--find-backup",cmd)
 def test_invalid_host(self):
  for bad in ["https://example.com.evil.test", "https://example.com@evil.test", "file:///etc/passwd", "https://127.0.0.1"]:
   with self.assertRaises(ValueError): build_command("katana",PROJECT,bad,defaults("katana"))
 def test_numeric_bounds(self):
  with self.assertRaises(ValueError): build_command("dirsearch",PROJECT,"https://example.com",{"rate":"1000"})
 def test_parser_filters_out_of_scope(self):
  item=parse_line("subfinder",'{"host":"api.example.com","sources":["crtsh"]}',PROJECT)
  self.assertEqual(item["value"],"api.example.com")
  self.assertIsNone(parse_line("subfinder",'{"host":"api.example.com.evil.test"}',PROJECT))
 def test_checklist_detail(self):
  self.assertGreaterEqual(len(STEPS),20)

if __name__ == '__main__': unittest.main()
