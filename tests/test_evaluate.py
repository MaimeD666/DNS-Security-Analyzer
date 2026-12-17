import unittest

from models.evaluate import counts, percent


class EvaluationTests(unittest.TestCase):
    def test_confusion_matrix_and_threshold(self):
        rows = [(1, 1, 0, 0.499), (1, 1, 0, 0.5)]
        for label, expected in [(0, {'TN': 1, 'FP': 1}), (1, {'FN': 1, 'TP': 1})]:
            self.assertEqual(counts(rows, label, lambda v: v.txt_ratio), expected)

    def test_zero_denominator(self):
        self.assertEqual(percent(0, 0), 'не определено')
        self.assertEqual(percent(0, 1), '0.00%')
