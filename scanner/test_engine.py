import unittest
from .engine import file_analysis,url_analysis,assess
class EngineTests(unittest.TestCase):
    def test_normal(self): self.assertEqual(assess(file_analysis(b'hello','demo.txt')[1]),(0,'Low'))
    def test_signature(self): self.assertEqual(assess(file_analysis(b'MZhello','demo.txt')[1]),(60,'High'))
    def test_url(self): self.assertEqual(assess(url_analysis('http://example.com')),(25,'Medium'))
    def test_invalid(self):
        with self.assertRaises(ValueError): url_analysis('file:///etc/passwd')
    def test_cap(self): self.assertEqual(assess([('a',120)]),(100,'High'))
