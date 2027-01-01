"""Turn CloudTrail exports into reviewable, evidence-linked cases."""
import argparse
import gzip
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from html import escape

RULES = {
    'TC01': ('High', 'Access key after non-MFA login',
             'Verify the login and key owner against the approved change record.'),
    'TC02': ('Critical', 'Admin policy followed by logging disruption',
             'Confirm the policy target and check the affected trail against independent logs.'),
    'TC03': ('Medium', 'Denied action later succeeds',
             'Check for an approved permission change or a different target resource.'),
}
DENIED = {'AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation'}


def obj(value):
    return value if isinstance(value, dict) else {}


def normalize(record):
    identity = obj(record.get('userIdentity'))
    fields = [record.get('eventID'), record.get('eventTime'), record.get('eventSource'),
              record.get('eventName'), record.get('recipientAccountId'),
              identity.get('principalId')]
    if not all(isinstance(x, str) and x.strip() for x in fields):
        raise ValueError('missing event, time, source or identity')
    uid, timestamp, service, action, account, actor = fields
    time = datetime.fromisoformat(timestamp)
    if not time.tzinfo:
        raise ValueError('missing time zone')
    params = obj(record.get('requestParameters'))
    response = obj(record.get('responseElements'))
    extra = obj(record.get('additionalEventData'))
    error = record.get('errorCode') or record.get('errorMessage')
    status = 'denied' if error in tuple(DENIED) else 'error' if error else 'ok'
    operation = (service, action)
    kind = ''
    if operation == ('signin.amazonaws.com', 'ConsoleLogin'):
        if response.get('ConsoleLogin') != 'Success':
            status = 'error'
        elif identity.get('type') == 'IAMUser' and extra.get('MFAUsed') == 'No':
            kind = 'login'
    elif operation == ('iam.amazonaws.com', 'CreateAccessKey'):
        kind = 'key'
    elif service == 'iam.amazonaws.com' and action in (
            'AttachUserPolicy', 'AttachRolePolicy', 'AttachGroupPolicy'):
        if params.get('policyArn') == 'arn:aws:iam::aws:policy/AdministratorAccess':
            kind = 'admin'
    elif service == 'cloudtrail.amazonaws.com' and action in ('StopLogging', 'DeleteTrail'):
        kind = 'trail'
    target = next((params[k] for k in ('userName', 'roleName', 'groupName', 'name', 'bucketName')
                   if isinstance(params.get(k), str)), '')
    return dict(id=uid, utc=time.astimezone(timezone.utc).isoformat(), account=account,
                actor=actor, service=service, action=action, status=status,
                target=target, kind=kind)


def read_records(path):
    opener = gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rt', encoding='utf-8-sig') as stream:
        data = json.load(stream)
    rows = obj(data).get('Records')
    if not isinstance(rows, list):
        raise ValueError(f'{path.name} needs a Records array')
    return rows


def investigate(rows, minutes=15):
    if not 1 <= minutes <= 1440:
        raise ValueError('Window must be 1 to 1440 minutes')
    unique = {}
    rejected = duplicates = 0
    for row in rows:
        try:
            event = normalize(obj(row))
        except (ValueError, OverflowError):
            rejected += 1
            continue
        key = event['account'], event['id']
        if key in unique:
            if event != unique[key]:
                raise ValueError('Conflicting normalized records for the same event ID')
            duplicates += 1
        unique[key] = event

    def instant(event):
        return datetime.fromisoformat(event['utc'])

    events = sorted(unique.values(), key=lambda e: (instant(e), e['id']))
    history = defaultdict(deque)
    cases = []
    for event in events:
        recent = history[event['account'], event['actor']]
        now = instant(event)
        while recent and now - instant(recent[0]) > timedelta(minutes=minutes):
            recent.popleft()
        if event['status'] == 'ok':
            prior = [e for e in recent if instant(e) < now]
            for rule, start, end in [('TC01', 'login', 'key'), ('TC02', 'admin', 'trail')]:
                if event['kind'] == end:
                    match = next((e for e in reversed(prior)
                                  if e['kind'] == start and e['status'] == 'ok'), None)
                    if match:
                        cases.append(dict(rule=rule, evidence=[match, event]))
            denials = []
            for old in reversed(prior):
                if (old['service'], old['action']) != (event['service'], event['action']):
                    continue
                if old['status'] == 'ok':
                    break
                if old['status'] == 'denied':
                    denials.append(old)
                if len(denials) == 3:
                    cases.append(dict(rule='TC03', evidence=denials[::-1] + [event]))
                    break
        recent.append(event)
    return dict(window_minutes=minutes, accepted=len(events), duplicates=duplicates,
                rejected=rejected, cases=cases)


def render(report):
    cards = []
    for case in report['cases']:
        rule = case['rule']
        level, title, advice = RULES[rule]
        actor = case['evidence'][-1]
        rows = ''.join(
            f"<li><time>{escape(e['utc'].replace('+00:00', 'Z'))}</time>"
            f"<strong>{escape(e['action'])}</strong> {escape(e['target'])} · {e['status']}"
            f"<small>{escape(e['service'])} / {escape(e['id'])}</small></li>"
            for e in case['evidence'])
        cards.append(f"""<details data-level="{level}"><summary>
        <b>{level}</b> {rule} · {title}
        <small>{escape(actor['account'])} / {escape(actor['actor'])}</small></summary>
        <ol>{rows}</ol><p>{advice}</p></details>""")
    template = Path(__file__).with_name('report.html').read_text(encoding='utf-8')
    return (template.replace('@@stats@@', f"{report['accepted']} events · {report['duplicates']} duplicates · "
                             f"{report['rejected']} rejected · {report['window_minutes']} min window")
            .replace('@@cases@@', ''.join(cards)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path, nargs='+')
    parser.add_argument('--minutes', type=int, default=15)
    parser.add_argument('--html', type=Path, help='Create a new standalone HTML report')
    args = parser.parse_args()
    try:
        result = investigate((r for path in args.inputs for r in read_records(path)), args.minutes)
        if args.html:
            with args.html.open('x', encoding='utf-8') as output:
                output.write(render(result))
    except (OSError, ValueError, EOFError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
