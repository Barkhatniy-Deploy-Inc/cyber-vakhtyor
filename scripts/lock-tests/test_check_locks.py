import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'check-locks.py'


def load_script():
    spec = importlib.util.spec_from_file_location('check_locks', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CheckLocksTests(unittest.TestCase):
    def check(self, requirements, lock):
        module = load_script()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'requirements.txt').write_text(requirements)
            (root / 'requirements.lock').write_text(lock)
            return module.check_service(root)

    def test_normalization_and_multiline_hashes(self):
        self.assertEqual([], self.check('My_Package==1.2\n',
            'my-package==1.2 \\\n    --hash=sha256:' + 'a' * 64 + '\n'))

    def test_missing_or_changed_direct_dependency(self):
        self.assertTrue(self.check('foo==2\n', 'foo==1\n'))
        self.assertTrue(self.check('foo==1\n', 'bar==1\n'))

    def test_duplicate_and_unsupported_direct_requirements_fail(self):
        for req in ('foo==1\nFOO==1\n', 'foo>=1\n', 'foo==1; python_version>"3"\n',
                    'foo[bar]==1\n', '-r other.txt\n', 'foo==1 # comment\n'):
            with self.subTest(req=req):
                self.assertTrue(self.check(req, 'foo==1\n'))

    def test_duplicate_unsupported_and_empty_lock_fail(self):
        for lock in ('foo==1\nFOO==1\n', 'foo==1; sys_platform=="linux"\n',
                     '-r other.txt\nfoo==1\n', '', 'foo==1 \\\n --hash=bad\n'):
            with self.subTest(lock=lock):
                self.assertTrue(self.check('foo==1\n', lock))

    def test_empty_requirements_fail(self):
        self.assertTrue(self.check('# empty\n', 'foo==1\n'))


if __name__ == '__main__':
    unittest.main()
