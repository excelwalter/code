"""Build a small fictional CloudTrail export for repeatable demos."""
import json
from datetime import datetime, timedelta, timezone


def event(index, minute, actor, service, action, **fields):
    time = datetime(2026, 12, 1, 9, tzinfo=timezone.utc) + timedelta(minutes=minute)
    return dict(eventID=f'demo-{index:02}', eventTime=time.isoformat(),
                recipientAccountId='000000000000', eventSource=service + '.amazonaws.com',
                eventName=action, userIdentity=dict(type='IAMUser', principalId=actor), **fields)


def sample():
    rows = [
        event(1, 0, 'analyst', 'signin', 'ConsoleLogin',
              responseElements={'ConsoleLogin': 'Success'}, additionalEventData={'MFAUsed': 'No'}),
        event(2, 3, 'analyst', 'iam', 'CreateAccessKey', requestParameters={'userName': 'analyst'}),
        event(3, 6, 'operator', 'iam', 'AttachRolePolicy', requestParameters={
            'roleName': 'DemoRole', 'policyArn': 'arn:aws:iam::aws:policy/AdministratorAccess'}),
        event(4, 9, 'operator', 'cloudtrail', 'StopLogging', requestParameters={'name': 'DemoTrail'}),
        *[event(i, i + 5, 'reviewer', 'iam', 'ListUsers', errorCode='AccessDenied')
          for i in range(5, 8)],
        event(8, 13, 'reviewer', 'iam', 'ListUsers'),
        event(9, 16, 'developer', 'signin', 'ConsoleLogin', responseElements={'ConsoleLogin': 'Success'},
              additionalEventData={'MFAUsed': 'Yes'}),
        event(10, 18, 'developer', 'iam', 'CreateAccessKey'),
        event(11, 21, 'operator', 'cloudtrail', 'DescribeTrails'),
    ]
    return rows


if __name__ == '__main__':
    records = sample()
    print(json.dumps({'Records': records[::-1] + [records[1]]}, indent=2))
