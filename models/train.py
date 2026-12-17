"""Обучить на train, выбрать регуляризацию на validation и сохранить параметры."""

import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from dns_analyzer.contracts import FeatureVector
from dns_analyzer.model import FEATURES, MODEL_PATH, transform, _load_path
from models.dataset import read_split


def matrix(vectors):
    return np.array([transform(FeatureVector(*row)) for row in vectors])


def training_data():
    sessions = read_split('train')
    _, background = sessions.pop('synthetic-background')
    class_sizes = Counter(label for label, _ in sessions.values())
    vectors, labels, weights = [], [], []
    for label, rows in sessions.values():
        # Суммарный вес класса 1/2, записи внутри класса равноправны.
        for vector, count in Counter(rows).items():
            vectors.append(vector)
            labels.append(label)
            weights.append(count / (2 * class_sizes[label] * len(rows)))
    # Добавляем фон весом 18% от исходного общего веса. После добавления
    # класс 0 весит 0.68 вместо 0.5. Восстанавливаем равенство сумм классов.
    weights = np.array(weights) * len(weights)
    n = len(background)
    x = np.vstack([matrix(vectors), matrix(background)])
    y = np.append(labels, np.zeros(n))
    weights = np.append(weights, np.full(n, weights.sum() * 0.18 / n))
    weights[y == 0] /= 1.36
    return x, y, weights


def parameters(net, scaler):
    return {
        'format': 'dns-mlp-v1', 'features': FEATURES, 'alpha': net.alpha,
        'mean': scaler.mean_.tolist(), 'scale': scaler.scale_.tolist(),
        'layers': [{'weights': w.T.tolist(), 'bias': b.tolist()}
                   for w, b in zip(net.coefs_, net.intercepts_)],
    }


def validation_score(classifier, groups):
    """Каждая запись даёт одинаковый вклад независимо от числа окон."""
    return np.mean([
        np.mean((classifier.predict_proba(x)[:, 1] >= 0.5) == label)
        for label, x in groups
    ])


def train():
    x, y, weights = training_data()
    scaler = StandardScaler().fit(x, sample_weight=weights)
    x = scaler.transform(x)
    validation = read_split('validation')
    raw = [v for _, rows in validation.values() for v in rows]
    groups = [(label, scaler.transform(matrix(rows))) for label, rows in validation.values()]

    baseline = LogisticRegression(max_iter=1000).fit(x, y, sample_weight=weights)
    print('Logistic validation:', validation_score(baseline, groups))
    best_score = -1
    for alpha in (1.0, 0.1, 0.01):
        net = MLPClassifier(hidden_layer_sizes=(16, 8), activation='relu',
                            solver='lbfgs', max_iter=1500, random_state=42, alpha=alpha)
        net.fit(x, y, sample_weight=weights)
        result = validation_score(net, groups)
        print(f'MLP alpha={alpha} validation: {result:.6f}, steps={net.n_iter_}')
        if result > best_score:
            best_score, best = result, net

    content = json.dumps(parameters(best, scaler), allow_nan=False, indent=2)
    # Сначала проверить экспорт. При сбое рабочая модель останется прежней.
    with TemporaryDirectory(dir=MODEL_PATH.parent) as tmp:
        candidate = Path(tmp) / MODEL_PATH.name
        candidate.write_text(content, encoding='utf-8')
        scorer = _load_path(candidate)
        predictions = [scorer(FeatureVector(*v)) for v in raw]
        vx = scaler.transform(matrix(raw))
        np.testing.assert_allclose(predictions, best.predict_proba(vx)[:, 1], atol=1e-12, rtol=0)
        candidate.replace(MODEL_PATH)
    print(f'{MODEL_PATH.name}: alpha={best.alpha}, проверено {len(raw)} оценок')


if __name__ == '__main__':
    with threadpool_limits(limits=1):
        train()
