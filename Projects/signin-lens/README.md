# SignIn Lens

Review a CSV export for unusual login patterns. Input stays on your machine. The program writes JSON to standard output so analysts can save results or feed another tool.

```sh
python signin.py sample.csv
python signin.py sample.csv --seconds 120 --threshold 3
python -m unittest -v
```

## Read the sample

Seven events yield three findings at the default threshold of three in five minutes.

| UTC | Finding | Evidence |
| --- | --- | --- |
| 08:02 | failure_burst | Three failures for mira from 192.0.2.14 |
| 08:03 | success_after_failures | The same account and source then succeed |
| 08:04:30 | multiple_accounts | This source has failed for mira, dev and lee |

Try the shorter window above. Only the first finding remains. At 08:03 the earliest failure is already outside the two-minute window.

## Bring your own export

Supply a UTF-8 CSV with a header. Use a timezone-aware ISO timestamp, a case-sensitive user identifier, an IPv4 or IPv6 address and either success or failure. See [sample.csv](sample.csv). Extra named columns are ignored. Invalid rows stop processing with exit code 2. A completed report exits 0 even with alerts.

The parser orders events by UTC time and preserves input order for ties. A deque per account and IP tracks failures. A second deque and frequency counter per IP track distinct accounts. Both windows include their boundaries. Alerts fire on threshold crossings. A success clears the matching account and IP history while retaining source-wide failures.

This batch design sorts in O(n log n) time and holds the export in memory. Duplicate rows count separately. Shared gateways and mistyped passwords can trigger alerts. Check device, MFA and session records before escalating.
