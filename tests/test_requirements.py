import ast
import re
import sys
import unittest
from pathlib import Path

IMPORT_DIST = {
    "dotenv": "python-dotenv",
}


def declared_requirements(root):
    names = set()
    for line in (Path(root) / "requirements.txt").read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        name = re.split(r"[<>=!\[]", line, maxsplit=1)[0]
        names.add(name.strip().lower().replace("_", "-"))
    return names


def imported_modules(root):
    root = Path(root)
    local = {path.stem for path in root.glob("*.py")}
    files = list(root.glob("*.py"))
    tests = root / "tests"
    if tests.is_dir():
        local.update(path.stem for path in tests.glob("*.py"))
        files.extend(tests.glob("*.py"))
    modules = set()
    for path in files:
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    modules.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                modules.add(node.module.split(".")[0])
    third_party = set()
    for name in modules:
        if name in sys.stdlib_module_names or name in local:
            continue
        third_party.add(name)
    return third_party


def missing_requirements(root):
    declared = declared_requirements(root)
    missing = []
    for module in sorted(imported_modules(root)):
        dist = IMPORT_DIST.get(module, module).lower().replace("_", "-")
        if dist not in declared:
            missing.append(f"{module} is imported but {dist} is not in requirements.txt")
    return missing


class RequirementsTests(unittest.TestCase):
    def test_third_party_imports_are_declared(self):
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(missing_requirements(root), [])
