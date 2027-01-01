"""Compare a stable directory with a trusted SHA-256 inventory."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path
from tempfile import TemporaryDirectory


def snapshot(root):
    files = {}

    def visit(folder):
        for path in folder.iterdir():
            before = path.lstat()
            if path.is_junction() or stat.S_ISLNK(before.st_mode):
                raise ValueError(f'Link encountered: {path!r}')
            if stat.S_ISDIR(before.st_mode):
                visit(path)
            elif stat.S_ISREG(before.st_mode):
                with path.open('rb') as stream:
                    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                after = path.lstat()
                for attr in ('st_size', 'st_mtime_ns', 'st_ino', 'st_dev'):
                    if getattr(before, attr) != getattr(after, attr):
                        raise ValueError(f'File changed during scan: {path!r}')
                files[path.relative_to(root).as_posix()] = digest
            else:
                raise ValueError(f'Unsupported entry: {path!r}')

    visit(root)
    return files


def compare(old, new):
    return {
        'added': sorted(new.keys() - old.keys()),
        'removed': sorted(old.keys() - new.keys()),
        'modified': sorted(p for p in old.keys() & new.keys() if old[p] != new[p]),
    }


def run(action, folder, manifest):
    root = folder.resolve(strict=True)
    if manifest.resolve().is_relative_to(root):
        raise ValueError('Keep the baseline outside the scanned folder')
    if action == 'init':
        files = snapshot(root)
        with manifest.open('x', encoding='utf-8') as stream:
            json.dump({'format': 'sha256-v1', 'files': files}, stream, sort_keys=True, indent=2)
        return {'tracked': len(files)}, 0

    data = json.loads(manifest.read_text(encoding='utf-8'))
    if (not isinstance(data, dict) or data.get('format') != 'sha256-v1'
            or not isinstance(data.get('files'), dict)
            or any(not isinstance(v, str) or not re.fullmatch('[0-9a-f]{64}', v)
                   for v in data['files'].values())):
        raise ValueError('Invalid baseline format')
    changes = compare(data['files'], snapshot(root))
    return changes, int(any(changes.values()))


def demo():
    with TemporaryDirectory() as tmp:
        folder = Path(tmp) / 'site'
        folder.mkdir()
        manifest = folder.parent / 'baseline.json'
        (folder / 'access.ini').write_bytes(b'role=guest')
        (folder / 'old.txt').touch()
        run('init', folder, manifest)
        (folder / 'access.ini').write_bytes(b'role=admin')
        (folder / 'old.txt').unlink()
        (folder / 'new.txt').touch()
        return run('check', folder, manifest)[0]


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest='action', required=True)
    commands.add_parser('demo')
    for action in ('init', 'check'):
        command = commands.add_parser(action)
        command.add_argument('folder', type=Path)
        command.add_argument('manifest', type=Path)
    args = cli.parse_args()
    try:
        if args.action == 'demo':
            result, code = demo(), 0
        else:
            result, code = run(args.action, args.folder, args.manifest)
    except (OSError, ValueError, RecursionError, RuntimeError) as error:
        cli.error(str(error))
    print(json.dumps(result, indent=2))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
