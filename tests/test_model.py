"""М1. Настоящие веса и проверка отказов без заглушек классификатора."""

import json
import math
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from dns_analyzer import model
from dns_analyzer.contracts import FeatureVector
from example_stream import EXPECTED_WINDOW


class ModelTests(unittest.TestCase):
    def test_real_model(self):
        scorer = model.load_scorer()
        normal = scorer(EXPECTED_WINDOW.features)
        other = scorer(FeatureVector(4, 1, 28, 0))
        for value in normal, other:
            self.assertTrue(math.isfinite(value) and 0 <= value <= 1)
        self.assertLess(normal, 0.5)
        self.assertGreaterEqual(other, 0.5)

    def test_bad_inputs(self):
        scorer = model.load_scorer()
        for row in [(0, 1, 0, 0), (1, math.nan, 3, 0), (1, 1, math.inf, 0),
                    (1, 1, 0, -0.5), (1, 1.1, 3, 0)]:
            with self.subTest(row=row), self.assertRaises(ValueError):
                scorer(FeatureVector(*row))

    def test_missing_and_corrupt_file(self):
        scorer = model.load_scorer()
        valid = json.loads(model.MODEL_PATH.read_text())
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'broken.json'
            with patch.object(model, 'MODEL_PATH', path):
                with self.assertRaisesRegex(RuntimeError, 'broken.json'):
                    model.load_scorer()
                for bad in ['{', '{}', json.dumps(dict(valid, scale=[1, 1, 0, 1])),
                            json.dumps(dict(valid, layers=valid['layers'][:-1])),
                            json.dumps(dict(valid, features=list(reversed(model.FEATURES))))]:
                    path.write_text(bad)
                    with self.assertRaises(RuntimeError):
                        model.load_scorer()
                self.assertLess(scorer(EXPECTED_WINDOW.features), 0.5)

    def test_nonfinite_weights_rejected_at_load(self):
        for value in (math.inf, -math.inf, math.nan):
            with self.subTest(value=value):
                data = json.loads(model.MODEL_PATH.read_text())
                data['layers'][0]['weights'][0][0] = value
                self.assert_invalid_model(data, 'Некорректные параметры сети')

    def test_hidden_layer_width_rejected_at_load(self):
        data = json.loads(model.MODEL_PATH.read_text())
        # Удаляем нейрон вместе со смещением и исходящими связями.
        # Матрицы всё ещё согласованы между собой, но ширина уже 15 вместо 16.
        first, second, _ = data['layers']
        first['weights'].pop()
        first['bias'].pop()
        for row in second['weights']:
            row.pop()
        self.assert_invalid_model(data, 'Неверная размерность параметров')

    def assert_invalid_model(self, data, message):
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'invalid.json'
            path.write_text(json.dumps(data), encoding='utf-8')
            with patch.object(model, 'MODEL_PATH', path):
                with self.assertRaisesRegex(RuntimeError, message):
                    model.load_scorer()
