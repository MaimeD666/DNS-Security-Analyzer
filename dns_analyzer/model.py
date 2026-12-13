"""Локальный MLP 4 → 16 → 8 → 1. Для применения достаточно стандартной библиотеки."""

import json
import math
from collections.abc import Callable
from dataclasses import fields
from pathlib import Path

from .contracts import FeatureVector

MODEL_PATH = Path(__file__).resolve().parents[1] / 'models' / 'mlp.json'
FEATURES = [field.name for field in fields(FeatureVector)]


def transform(features: FeatureVector) -> tuple[float, ...]:
    n, u, length, txt = (getattr(features, k) for k in FEATURES)
    if not (math.isfinite(n) and n >= 1 and float(n).is_integer()
            and 0 <= u <= 1 and 0 <= length <= 253 and 0 <= txt <= 1):
        raise ValueError('Некорректные признаки DNS-окна')
    return math.log1p(n), u, math.log1p(length), txt


def _vector(values, size):
    if not isinstance(values, list) or len(values) != size:
        raise ValueError('Неверная размерность параметров')
    if not all(type(v) in (float, int) and math.isfinite(v) for v in values):
        raise ValueError('Некорректные параметры сети')
    return values


def _read_model(path):
    model = json.loads(path.read_text(encoding='utf-8'))
    if model['format'] != 'dns-mlp-v1' or model['features'] != FEATURES:
        raise ValueError('Несовместимая версия модели или порядок признаков')
    mean = _vector(model['mean'], 4)
    scale = _vector(model['scale'], 4)
    if min(scale) <= 0:
        raise ValueError('Неверный масштаб признаков')
    layers = []
    for layer, (inputs, outputs) in zip(model['layers'], [(4, 16), (16, 8), (8, 1)], strict=True):
        bias = _vector(layer['bias'], outputs)
        weights = [_vector(w, inputs) for w in layer['weights']]
        layers.append(list(zip(weights, bias, strict=True)))
    return mean, scale, layers


def load_scorer() -> Callable[[FeatureVector], float]:
    """Прочитать и проверить параметры один раз. Ошибки передаются контроллеру."""
    return _load_path(MODEL_PATH)


def _load_path(path: Path) -> Callable[[FeatureVector], float]:
    try:
        mean, scale, layers = _read_model(path)
    except (OSError, KeyError, TypeError, ValueError, OverflowError) as error:
        raise RuntimeError(f'Не удалось загрузить модель {path.name}: {error}') from error

    def score(features: FeatureVector) -> float:
        values = [(x - m) / s for x, m, s in zip(transform(features), mean, scale)]
        for i, layer in enumerate(layers):
            values = [b + sum(w * x for w, x in zip(weights, values))
                      for weights, b in layer]
            if not all(map(math.isfinite, values)):
                raise ArithmeticError('Ошибка вычисления оценки модели')
            if i < len(layers) - 1:
                values = [max(0.0, x) for x in values]
        z = values[0]
        exp = math.exp(-abs(z))
        return 1 / (1 + exp) if z >= 0 else exp / (1 + exp)

    return score
