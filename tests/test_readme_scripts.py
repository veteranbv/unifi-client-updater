import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text()


class ReadmeScriptTests(unittest.TestCase):
    def test_readme_script_names_exist(self):
        names = sorted(set(re.findall(r"[\w./-]+\.py", README)))
        missing = [name for name in names if not (ROOT / Path(name)).is_file()]
        self.assertEqual(missing, [])

    def test_the_project_structure_names_every_script(self):
        structure, descriptions = README.split("## Project Structure")[1].split("```\n", 1)
        for script in ROOT.glob("*.py"):
            self.assertIn(f"── {script.name}\n", structure)
            self.assertIn(f"- `{script.name}`: ", descriptions)

    def test_the_virtual_environment_is_an_ignored_folder(self):
        # Since Python 3.13, venv writes a .gitignore into its folder. In the
        # project directory itself, that would replace the .gitignore of the project.
        folders = re.findall(r"-m venv (\S+)", README)
        self.assertEqual(len(folders), 1)
        self.assertIn(f"{folders[0]}/", (ROOT / ".gitignore").read_text().splitlines())
        self.assertIn(f"source {folders[0]}/bin/activate\n", README)

    def test_the_directory_has_the_name_of_the_repository(self):
        self.assertEqual(re.findall(r"^ *cd (\S+)$", README, re.M), ["unifi-client-updater"])

    def test_each_preview_option_is_described(self):
        for script in ROOT.glob("*.py"):
            if '"--dry-run"' in script.read_text():
                self.assertIn(f"python {script.name} --dry-run\n", README)
