import unittest
from pathlib import Path
from authscope.services.har_parser import parse_har, route_pattern

class ParserTest(unittest.TestCase):
 def test_demo(self):
  raw=(Path(__file__).resolve().parents[1]/'samples'/'demo.har').read_bytes()
  report=parse_har(raw,'shop.example.test',True)
  self.assertEqual(len(report.rows),7)
  self.assertEqual(report.out_of_scope,1)
  self.assertTrue(any('/api/orders/{id}'==r['route'] for r in report.rows))
 def test_route(self):
  self.assertEqual(route_pattern('/api/orders/123'),'/api/orders/{id}')

if __name__=='__main__':unittest.main()
