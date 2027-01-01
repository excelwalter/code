# TrailCase

**Cloud incident investigation with Python and AWS CloudTrail**

Which events deserve a closer look together? TrailCase turns exported AWS management events into a searchable incident queue. Each case includes a rule ID, severity, UTC timeline, source event IDs and a suggested verification step. Runs offline using the Python 3.12 standard library.

## Try it in one minute

From this folder, run the following commands. On Windows, replace `python` with `py -3.12` if needed.

```sh
python trailcase.py sample.json --html review.html
python -m unittest -v
```

Open review.html locally. Select Critical and expand the operator case. The example shows AdministratorAccess attached to DemoRole three minutes before logging stopped on DemoTrail. Search for demo-04 to return to the exact evidence. Verify who authorized each action before escalating.

The [synthetic export](sample.json) contains 12 out-of-order records including one duplicate. Expect 11 distinct events and three cases. The developer login with MFA followed by key creation is a negative control. Run `python trailcase.py sample.json --minutes 2` to see all three cases disappear. A tighter window can miss related activity.

## Detection rules

| ID | Priority | Required sequence | Possible benign explanation |
| --- | --- | --- | --- |
| TC01 | High | Successful IAM user console login with explicit MFAUsed=No, then successful CreateAccessKey | Scheduled key rotation |
| TC02 | Critical | Attach the AWS commercial AdministratorAccess policy to a user, role or group, then StopLogging or DeleteTrail | Approved trail migration |
| TC03 | Medium | Three recorded denials then success for the same service and action since its previous success | Permission rollout or a different resource |

Events must share recipient account and principal ID. The window includes its lower bound and defaults to 15 minutes. Equal timestamps cannot establish that a precursor came before the triggering action. Priority reflects the rule, not a probability of compromise.

## Processing and tradeoffs

1. Load one or more CloudTrail JSON files containing a Records array, optionally compressed with gzip. Event history CSV and LookupEvents wrappers require conversion first.
2. Retain selected identity, service, target and outcome fields. Count rows lacking required identifiers or timezone-aware timestamps as rejected. Deduplicate on recipient account and event ID. Conflicting normalized copies stop the run.
3. Sort by UTC timestamp and maintain a sliding history per actor and account. A success can generate separate findings under different rules.
4. Emit JSON to standard output and optionally create a standalone HTML report. An existing HTML file is never overwritten.

```sh
python trailcase.py first.json.gz second.json.gz --minutes 30 --html investigation.html > cases.json
```

**Data handling.** Reports contain identifiers and resource names. Keep exports and reports private. No credentials or external services are required. A malformed file aborts processing. Check the rejected count before trusting an empty queue.

**Limitations.** Actor IDs can span multiple sessions. The rules do not join across role changes or prove causality. TC03 checks service and operation, not resource equality. For non-login operations, the absence of errorCode and errorMessage is treated as success. Incomplete exports can mislead. Records are sorted in memory and a dense single-actor window can require quadratic work. Use bounded exports. The tests use synthetic data and do not estimate production accuracy.

## Reproduce and extend

[demo.py](demo.py) produces the fixture. [test_trailcase.py](test_trailcase.py) covers evidence ordering, account isolation, duplicate handling, compression, missing MFA data, time boundaries and HTML escaping. To add a rule, define its triage text in RULES, classify the relevant event in normalize, then test both matching and benign sequences in investigate.

AWS field references · [Record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) · [Identity fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) · [Console sign-ins](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
