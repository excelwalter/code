# Cybersecurity labs

Two offline Python projects for investigating an incident. Start with the sign-in timeline, then check which files changed. Both demos use synthetic data and require Python 3.12+ with no third-party packages.

| Project | Question | Run from this directory |
| --- | --- | --- |
| [SignIn Lens](signin-lens/) | Which sign-ins deserve review? | `python signin-lens/signin.py signin-lens/sample.csv` |
| [Baseline Watch](baseline-watch/) | What changed since the last trusted snapshot? | `python baseline-watch/watch.py demo` |

On Windows you can use `py -3.12` in place of `python`. Run each test suite from here.

```sh
python -m unittest discover -s signin-lens -v
python -m unittest discover -s baseline-watch -v
```

The examples are independent. A sign-in alert alone cannot establish who changed a file. Keep real logs, manifests and reports out of public repositories.
