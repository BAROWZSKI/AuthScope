import unittest
from pathlib import Path
from jinja2 import Environment

class TemplateTest(unittest.TestCase):
 def test_jinja_syntax(self):
  for path in (Path(__file__).resolve().parents[1]/'authscope'/'templates').rglob('*.html'):
   with self.subTest(template=path.name):
    Environment().parse(path.read_text(encoding='utf-8'))

if __name__ == '__main__':unittest.main()
