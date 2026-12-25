"""Synthetic threshold and attribution cases for the six correlation rules.

Run after building the native engines with python -m unittest discover
-s tests -p test_correlation_boundaries.py -v
"""
import unittest

from sentinel.batch import analyze_batch
from sentinel.correlator import correlate


# Tuple fields are severity, failed logins, suspicious flag and source.
QUIET = (0, 0, False, "one")
FLAG = (0, 0, True, "one")
HIGH = (8, 1, False, "one")  # 50
CRIT = (10, 0, True, "one")  # 80
OTHER = (10, 0, True, "two")

# Numbers in the expected findings refer to one-based event positions.
# Include incidental findings so any missing or additional rule fails the case.
CASES = [
    ("empty", [], []),
    ("below storm", [(0, 9, False, "one")], []),
    ("storm", [(0, 10, False, "one"), QUIET], [(1, [1])]),
    ("single process", [QUIET, FLAG], []),
    ("two processes", [FLAG, QUIET, FLAG], [(2, [1, 3])]),
    ("same source", [CRIT, CRIT], [(2, [1, 2]), (4, [1, 2]), (5, [1, 2])]),
    ("distinct sources", [CRIT, QUIET, OTHER],
     [(2, [1, 3]), (3, [1, 3]), (4, [1, 3])]),
    ("below half", [QUIET, HIGH, QUIET], []),
    ("exactly half", [QUIET, HIGH], [(4, [2])]),
    ("one below seven", [(7, 0, False, "one"), (6, 0, False, "two")], []),
    ("all seven", [(7, 0, False, "one"), (7, 0, False, "two")], [(5, [1, 2])]),
    ("score 98", [(10, 9, True, "one")], [(4, [1]), (5, [1])]),
    ("score 100", [(10, 10, True, "one")],
     [(1, [1]), (4, [1]), (5, [1]), (6, [1])]),
    ("two storms", [(1, 10, False, "one"), (2, 11, False, "one")],
     [(1, [1]), (1, [2])]),
]


class CorrelationBoundaries(unittest.TestCase):
    def test_thresholds_and_attribution(self):
        for label, rows, findings in CASES:
            events = [
                dict(id=f"E{i}", source=source, severity=severity,
                     failed_logins=failed, suspicious_process=flag)
                for i, (severity, failed, flag, source) in enumerate(rows, 1)
            ]
            expected = [(f"CORR-{rule:03d}", tuple(sorted(f"E{i}" for i in ids)))
                        for rule, ids in findings]
            for reverse in (False, True):
                with self.subTest(case=label, reverse=reverse):
                    batch = analyze_batch(events[::-1] if reverse else events)
                    self.assertEqual(batch.errors, [])
                    self.assertEqual(len(batch.scored), len(rows))
                    actual = [(f.rule_id, tuple(sorted(f.event_ids)))
                              for f in correlate(batch.scored)]
                    self.assertCountEqual(actual, expected)
