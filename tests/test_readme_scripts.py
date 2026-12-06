import re
import unittest
from pathlib import Path


class ReadmeScriptTests(unittest.TestCase):
    def test_readme_script_names_exist(self):
        root = Path(__file__).resolve().parents[1]
        readme = (root / "README.md").read_text()
        names = sorted(set(re.findall(r"[\w./-]+\.py", readme)))
        missing = [name for name in names if not (root / Path(name)).is_file()]
        self.assertEqual(missing, [])
