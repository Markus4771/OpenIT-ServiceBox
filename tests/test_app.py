import unittest
import app

class AppTests(unittest.TestCase):
    def test_version(self):
        self.assertTrue(app.VERSION.startswith("0."))
    def test_system_info(self):
        info = app.system_info()
        self.assertIn("architecture", info)
        self.assertGreater(info["cpu_count"], 0)

if __name__ == "__main__":
    unittest.main()
