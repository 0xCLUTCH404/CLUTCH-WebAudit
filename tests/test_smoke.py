import unittest
import main
class Smoke(unittest.TestCase):
 def test_import(self): self.assertIsNotNone(main)
