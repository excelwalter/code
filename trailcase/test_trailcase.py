import gzip
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from demo import sample
from trailcase import investigate, read_records, render


class Cases(unittest.TestCase):
    def setUp(self):
        self.rows = sample()

    def test_evidence_order_and_duplicates(self):
        report = investigate(self.rows[::-1] + self.rows)
        self.assertEqual((report['accepted'], report['duplicates']), (11, 11))
        self.assertEqual([(c['rule'], [e['id'] for e in c['evidence']]) for c in report['cases']],
                         [('TC01', ['demo-01', 'demo-02']), ('TC02', ['demo-03', 'demo-04']),
                          ('TC03', ['demo-05', 'demo-06', 'demo-07', 'demo-08'])])

    def test_boundary(self):
        self.assertEqual(len(investigate(self.rows, 3)['cases']), 3)
        self.assertFalse(investigate(self.rows, 2)['cases'])

    def test_same_timestamp(self):
        self.rows[1]['eventTime'] = self.rows[0]['eventTime']
        self.assertFalse(investigate(self.rows[:2])['cases'])

    def test_account_isolation(self):
        self.rows[1]['recipientAccountId'] = '111111111111'
        self.assertFalse(investigate(self.rows[:2])['cases'])

    def test_identity_isolation(self):
        self.rows[3]['userIdentity']['principalId'] = 'other'
        self.assertFalse(investigate(self.rows[2:4])['cases'])

    def test_missing_mfa_is_unknown(self):
        del self.rows[0]['additionalEventData']
        self.assertFalse(investigate(self.rows[:2])['cases'])

    def test_failed_login(self):
        self.rows[0]['responseElements']['ConsoleLogin'] = 'Failure'
        self.assertFalse(investigate(self.rows[:2])['cases'])

    def test_denied_trail_change(self):
        self.rows[3]['errorCode'] = 'AccessDenied'
        self.assertFalse(investigate(self.rows[2:4])['cases'])

    def test_other_policy(self):
        self.rows[2]['requestParameters']['policyArn'] = 'arn:aws:iam::aws:policy/ReadOnlyAccess'
        self.assertFalse(investigate(self.rows[2:4])['cases'])

    def test_success_resets_denials(self):
        self.rows[5].pop('errorCode')
        self.assertFalse(investigate(self.rows[4:8])['cases'])

    def test_service_isolation(self):
        self.rows[7]['eventSource'] = 'other.amazonaws.com'
        self.assertFalse(investigate(self.rows[4:8])['cases'])

    def test_bad_rows(self):
        self.assertEqual(investigate([None, {}, dict(self.rows[0], eventTime='bad')])['rejected'], 3)

    def test_conflicting_ids(self):
        with self.assertRaises(ValueError):
            investigate([self.rows[0], dict(self.rows[0], eventName='different')])

    def test_escape_untrusted_data(self):
        self.rows[1]['requestParameters']['userName'] = '<script>alert(1)</script>'
        html = render(investigate(self.rows))
        self.assertIn('&lt;script&gt;', html)
        self.assertNotIn('<script>alert', html)

    def test_compressed_export(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'log.json.gz'
            path.write_bytes(gzip.compress(json.dumps({'Records': self.rows}).encode()))
            self.assertEqual(read_records(path), self.rows)
