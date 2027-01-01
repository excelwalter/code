# Baseline Watch

Compare file contents against an earlier inventory. The demo builds a temporary site, changes a role from guest to admin, removes one file and adds another. The role strings have the same length, so a size-only check would miss the edit.

```sh
python watch.py demo
python -m unittest -v
```

Expected demo output

```json
{"added":["new.txt"],"removed":["old.txt"],"modified":["access.ini"]}
```

## Run a real comparison

Choose an existing, stable directory such as site. Start from a known-good copy.

```sh
python watch.py init site baseline.json
python watch.py check site baseline.json
```

The first command streams each regular file through SHA-256 and stores relative paths with their digests. Keep the manifest outside the scanned tree in a protected location. Initialization refuses to overwrite existing files. After authorized changes, review the differences and use a fresh manifest name.

| Exit | Meaning |
| --- | --- |
| 0 | Clean check, completed initialization or successful demo |
| 1 | Check found changes |
| 2 | Invalid input or scan error |

The scanner rejects links and junctions inside the directory. Renames appear as removal and addition. Empty folders, permissions and timestamp-only changes are outside scope. This is a point-in-time comparison for stable files. Concurrent writes can invalidate results. A party able to rewrite the baseline can hide changes. Review unexpected paths against deployment records before restoring anything.
