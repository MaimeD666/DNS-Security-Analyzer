"""М2. Оценить сохранённую модель без подбора порога и переобучения."""

import csv
import hashlib
from collections import Counter

from data.prepare import FEATURES, OUTPUT
from dns_analyzer.contracts import FeatureVector
from dns_analyzer.model import MODEL_PATH, load_scorer
from models.dataset import read_split


def percent(numerator, denominator):
    return f'{numerator / denominator:.2%}' if denominator else 'не определено'


def counts(rows, label, scorer):
    result = Counter()
    for vector in rows:
        alarm = scorer(FeatureVector(*vector)) >= 0.5
        if label == 1:
            result['TP' if alarm else 'FN'] += 1
        else:
            result['FP' if alarm else 'TN'] += 1
    return result


def report(title, sessions, scorer):
    print(f'\n## {title}\n')
    print('| Запись | Окон | TP | FP | TN | FN |')
    print('|---|---:|---:|---:|---:|---:|')
    total = Counter()
    for name, (label, rows) in sessions.items():
        result = counts(rows, label, scorer)
        total.update(result)
        print(f"| {name} | {len(rows)} | {result['TP']} | {result['FP']} | "
              f"{result['TN']} | {result['FN']} |")
    tp, fp, tn, fn = (total[k] for k in ('TP', 'FP', 'TN', 'FN'))
    print(f'| Всего | {total.total()} | {tp} | {fp} | {tn} | {fn} |\n')
    print(f'- Precision — {percent(tp, tp + fp)}')
    print(f'- Recall — {percent(tp, tp + fn)}')
    print(f'- F1 — {percent(2 * tp, 2 * tp + fp + fn)}')
    print(f'- Доля ложных тревог среди обычных окон — {percent(fp, fp + tn)}')


def main():
    scorer = load_scorer()
    digest = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    print('# М2. Проверка V2 при пороге 0.5\n')
    print(f'SHA-256 файла mlp.json — `{digest}`.\n')
    print('Источники и состав групп описаны в [манифестах и плане разделения](../data/README.md). '
          'Синтетические окна указаны отдельно от записей.\n')
    print('| Набор | Сеансов 0 | Окон 0 | Сеансов 1 | Окон 1 | Искусственных окон 0 |')
    print('|---|---:|---:|---:|---:|---:|')
    splits = {part: read_split(part) for part in ('train', 'validation', 'test', 'additional')}
    for split, sessions in splits.items():
        synthetic = sum(len(rows) for name, (_, rows) in sessions.items()
                        if name.startswith('synthetic-'))
        data = []
        for label in [0, 1]:
            sizes = [len(v) for name, (y, v) in sessions.items()
                     if y == label and not name.startswith('synthetic-')]
            data.extend([len(sizes), sum(sizes)])
        print(f'| {split} |', ' | '.join(map(str, data)), f'| {synthetic} |')

    report('Исходный контроль', splits['test'], scorer)
    report('Дополнительный контроль', splits['additional'], scorer)
    with (OUTPUT / 'windows.csv').open() as stream:
        wildcard = [tuple(float(r[k]) for k in FEATURES) for r in csv.DictReader(stream)
                    if r['session_id'] == 'wildcard']
    flagged = sum(scorer(FeatureVector(*row)) >= 0.5 for row in wildcard)
    print(f'\nОтдельная запись wildcard — {flagged} тревог из {len(wildcard)} '
          f'({percent(flagged, len(wildcard))}). В матрицу ошибок не включена, '
          'поскольку у окон нет подтверждённых индивидуальных меток.')
    print('\n[Разбор ошибок и ограничений](README.md#ограничения)')


if __name__ == '__main__':
    main()
