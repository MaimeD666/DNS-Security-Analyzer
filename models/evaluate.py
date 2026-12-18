import csv
import hashlib
from collections import Counter

from data.prepare import FEATURES, OUTPUT
from dns_analyzer.contracts import FeatureVector
from dns_analyzer.model import MODEL_PATH, load_scorer
from models.dataset import read_split

THRESHOLD = 0.5


def percent(numerator, denominator):
    return f'{numerator / denominator:.2%}' if denominator else 'не определено'


def counts(rows, label, scorer):
    result = Counter()
    for vector in rows:
        alarm = scorer(FeatureVector(*vector)) >= THRESHOLD
        if label == 1:
            result['TP' if alarm else 'FN'] += 1
        else:
            result['FP' if alarm else 'TN'] += 1
    return result


def report(title, sessions, scorer):
    print(f'\n{title}')
    row = '{:<18} {:>6} {:>6} {:>6} {:>6} {:>6}'
    print(row.format('Запись', 'Окон', 'TP', 'FP', 'TN', 'FN'))
    total = Counter()
    for name, (label, rows) in sessions.items():
        result = counts(rows, label, scorer)
        total.update(result)
        print(row.format(name, len(rows), result['TP'], result['FP'], result['TN'], result['FN']))
    tp, fp, tn, fn = (total[k] for k in ('TP', 'FP', 'TN', 'FN'))
    print(row.format('Всего', total.total(), tp, fp, tn, fn))
    print(f'Precision {percent(tp, tp + fp)}  Recall {percent(tp, tp + fn)}  '
          f'F1 {percent(2 * tp, 2 * tp + fp + fn)}  FPR {percent(fp, fp + tn)}')


def main():
    scorer = load_scorer()
    digest = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    print(f'{MODEL_PATH.name}  SHA-256 {digest}')
    print(f'Порог ALERT  {THRESHOLD}')
    summary = '{:<12} {:>10} {:>8} {:>10} {:>8} {:>14}'
    print()
    print(summary.format('Выборка', 'Записей 0', 'Окон 0', 'Записей 1', 'Окон 1', 'Синт. окон 0'))
    splits = {part: read_split(part) for part in ('train', 'validation', 'test', 'additional')}
    for split, sessions in splits.items():
        synthetic = sum(len(rows) for name, (_, rows) in sessions.items()
                        if name.startswith('synthetic-'))
        data = []
        for label in [0, 1]:
            sizes = [len(v) for name, (y, v) in sessions.items()
                     if y == label and not name.startswith('synthetic-')]
            data.extend([len(sizes), sum(sizes)])
        print(summary.format(split, *data, synthetic))

    report('Исходный контроль', splits['test'], scorer)
    report('Дополнительный контроль', splits['additional'], scorer)
    with (OUTPUT / 'windows.csv').open() as stream:
        wildcard = [tuple(float(r[k]) for k in FEATURES) for r in csv.DictReader(stream)
                    if r['session_id'] == 'wildcard']
    flagged = sum(scorer(FeatureVector(*row)) >= THRESHOLD for row in wildcard)
    print(f'\nWildcard без метки  {flagged} ALERT из {len(wildcard)} окон ({percent(flagged, len(wildcard))})')


if __name__ == '__main__':
    main()
