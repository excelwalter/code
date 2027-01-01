import unittest
from io import StringIO
from pathlib import Path
from signin import analyze, parse


class SignIns(unittest.TestCase):
    def setUp(self):
        with Path(__file__).with_name('sample.csv').open() as stream:
            self.events = parse(stream)

    def rules(self, events, **kwargs):
        return [f['rule'] for f in analyze(events, **kwargs)['findings']]

    def test_sample(self):
        self.assertEqual(self.rules(self.events), ['failure_burst', 'success_after_failures', 'multiple_accounts'])

    def test_inclusive_window(self):
        self.assertEqual(self.rules(self.events[:4], seconds=120), ['failure_burst'])
        self.assertFalse(self.rules(self.events[:4], seconds=119))

    def test_success_resets_pair(self):
        self.assertFalse(self.rules(self.events[:3] + self.events[4:5] + [(self.events[5][0], 'mira', '192.0.2.14', 'failure')]))

    def test_distinct_users_and_expiration(self):
        self.assertFalse(self.rules(self.events[-3:], threshold=3))
        self.assertFalse(self.rules(self.events, seconds=20))

    def test_timezone_and_order(self):
        data = 'timestamp,user,ip,result\n2026-01-01T01:00Z,a,::1,success\n2026-01-01T05:30+05:30,b,::1,failure'
        self.assertEqual(parse(StringIO(data))[0][1], 'b')

    def test_invalid_input(self):
        for row in ['2026-01-01,a,::1,success', '2026-01-01T01:00Z,a,bad,success', 'a,b']:
            with self.assertRaises(ValueError):
                parse(StringIO('timestamp,user,ip,result\n' + row))
