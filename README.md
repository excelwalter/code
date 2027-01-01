# Cybersecurity projects

[Explore all three projects](Projects/) · Python 3.12+ · Offline demos with synthetic data

| Project | What it does |
| --- | --- |
| [TrailCase](Projects/trailcase/) | Groups AWS CloudTrail events into searchable incident timelines. |
| [SignIn Lens](Projects/signin-lens/) | Flags repeated login failures and sign-ins that follow them. |
| [Baseline Watch](Projects/baseline-watch/) | Compares file hashes to identify edits, additions and deletions. |

## Try TrailCase

From the repository root, run the following command and open `review.html` in your browser.

```sh
python Projects/trailcase/trailcase.py Projects/trailcase/sample.json --html review.html
```

The sample produces three cases. Select **Critical** to inspect the timeline for a policy change followed by a logging interruption.
