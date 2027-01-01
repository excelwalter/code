import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from watch import demo, run


class Integrity(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / 'data'
        self.folder.mkdir()
        self.manifest = self.folder.parent / 'saved.json'

    def test_same_size_and_path_changes(self):
        self.assertEqual(demo(), dict(added=['new.txt'], removed=['old.txt'], modified=['access.ini']))

    def test_nested_binary(self):
        sub = self.folder / 'nested'
        sub.mkdir()
        path = sub / 'payload.bin'
        path.write_bytes(bytes(range(256)))
        run('init', self.folder, self.manifest)
        self.assertEqual(run('check', self.folder, self.manifest)[1], 0)
        path.unlink()
        changes, code = run('check', self.folder, self.manifest)
        self.assertEqual((changes['removed'], code), (['nested/payload.bin'], 1))

    def test_no_overwrite(self):
        self.manifest.write_bytes(b'original')
        with self.assertRaises(FileExistsError):
            run('init', self.folder, self.manifest)
        self.assertEqual(self.manifest.read_bytes(), b'original')

    def test_nested_baseline(self):
        with self.assertRaises(ValueError):
            run('init', self.folder, self.folder / 'baseline.json')

    def test_corrupt(self):
        self.manifest.write_bytes(b'{"format":"sha256-v1","files":{"a":"bad"}}')
        with self.assertRaises(ValueError):
            run('check', self.folder, self.manifest)

    def test_link(self):
        try:
            (self.folder / 'link').symlink_to(self.manifest)
        except OSError:
            self.skipTest('Symlink creation unavailable')
        with self.assertRaises(ValueError):
            run('init', self.folder, self.manifest)
