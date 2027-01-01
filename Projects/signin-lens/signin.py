"""Correlate sign-in events from a local CSV export."""
import argparse
import csv
import json
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path


def parse(stream):
    reader = csv.DictReader(stream, strict=True)
    fields = reader.fieldnames or []
    if len(set(fields)) != len(fields) or not {'timestamp', 'user', 'ip', 'result'} <= set(fields):
        raise ValueError('Expected unique columns including timestamp,user,ip,result')
    events = []
    for row in reader:
        try:
            time = datetime.fromisoformat(row['timestamp'])
            account = row['user'].strip()
            source = str(ip_address(row['ip']))
            result = row['result']
            if (None in row or not time.tzinfo or not account
                    or result not in ('failure', 'success')):
                raise ValueError
            events.append((time.astimezone(timezone.utc), account, source, result))
        except (TypeError, AttributeError, ValueError, OverflowError) as exc:
            raise ValueError(f'Invalid event ending on line {reader.line_num}') from exc
    return sorted(events, key=lambda event: event[0])


def analyze(events, seconds=300, threshold=3):
    if seconds < 1 or threshold < 2:
        raise ValueError('Window must be positive and threshold at least 2')
    window = timedelta(seconds=seconds)
    pairs = defaultdict(deque)
    sources = defaultdict(deque)
    counts = defaultdict(Counter)
    findings = []
    for time, user, ip, result in events:
        attempts = pairs[user, ip]
        while attempts and time - attempts[0] > window:
            attempts.popleft()
        evidence = dict(utc=time.isoformat(), ip=ip, user=user)
        if result == 'success':
            if len(attempts) >= threshold:
                findings.append(dict(rule='success_after_failures', failures=len(attempts), **evidence))
            attempts.clear()
            continue

        attempts.append(time)
        if len(attempts) == threshold:
            findings.append(dict(rule='failure_burst', failures=threshold, **evidence))

        recent, users = sources[ip], counts[ip]
        while recent and time - recent[0][0] > window:
            _, expired = recent.popleft()
            users[expired] -= 1
            if not users[expired]:
                del users[expired]
        crossed = user not in users and len(users) == threshold - 1
        users[user] += 1
        recent.append((time, user))
        if crossed:
            findings.append(dict(rule='multiple_accounts', utc=time.isoformat(),
                                 ip=ip, accounts=sorted(users)))
    return dict(events=len(events), window_seconds=seconds, threshold=threshold, findings=findings)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('csv', type=Path)
    cli.add_argument('--seconds', type=int, default=300)
    cli.add_argument('--threshold', type=int, default=3)
    args = cli.parse_args()
    try:
        with args.csv.open(encoding='utf-8-sig', newline='') as stream:
            report = analyze(parse(stream), args.seconds, args.threshold)
    except (OSError, ValueError, OverflowError, csv.Error) as error:
        cli.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
