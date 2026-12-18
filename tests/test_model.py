from unittest import TestCase
from unittest.mock import patch

from dns_analyzer import model
from dns_analyzer.contracts import FeatureVector
from example_stream import EXPECTED_WINDOW
from models.evaluate import counts, percent


class ModelTests(TestCase):
    def test_neural_network(self):
        score = model.load_scorer()
        normal = score(EXPECTED_WINDOW.features)
        suspicious = score(FeatureVector(3, 1, 10, 0))
        self.assertTrue(0 <= normal < 0.5 <= suspicious <= 1, (normal, suspicious))
        with self.assertRaises(ValueError):
            score(FeatureVector(0, 0, 0, 0))
        with patch.object(model, "MODEL_PATH", model.MODEL_PATH.with_name("missing.json")):
            with self.assertRaises(RuntimeError):
                model.load_scorer()

        rows = [(1, 1, 0, 0.499), (1, 1, 0, 0.5)]
        for label, expected in [(0, {"TN": 1, "FP": 1}), (1, {"FN": 1, "TP": 1})]:
            self.assertEqual(counts(rows, label, lambda v: v.txt_ratio), expected)
        self.assertEqual(percent(0, 0), "не определено")
