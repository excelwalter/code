# Cybersecurity labs

Three offline Python projects for investigating incidents. All demos use synthetic data and require Python 3.12+ with no third-party packages.

| Project | Question | Run from this directory |
| --- | --- | --- |
| [TrailCase](trailcase/) | Which AWS events form a suspicious sequence? | `python trailcase/trailcase.py trailcase/sample.json --html review.html` |
| [SignIn Lens](signin-lens/) | Which sign-ins deserve review? | `python signin-lens/signin.py signin-lens/sample.csv` |
| [Baseline Watch](baseline-watch/) | What changed since the last trusted snapshot? | `python baseline-watch/watch.py demo` |

On Windows you can use `py -3.12` in place of `python`. Run each test suite from here.

```sh
python -m unittest discover -s trailcase -v
python -m unittest discover -s signin-lens -v
python -m unittest discover -s baseline-watch -v
```

The examples are independent. A sign-in alert alone cannot establish who changed a file. Keep real logs, manifests and reports out of public repositories.
