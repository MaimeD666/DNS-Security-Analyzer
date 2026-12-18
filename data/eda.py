import csv
from collections import Counter, defaultdict
from random import Random
from statistics import quantiles

from data.prepare import FEATURES, OUTPUT


def repeated_in_random_split(rows):
    shuffled = list(rows)
    Random(42).shuffle(shuffled)
    border = int(len(rows) * 0.8)
    known = set(shuffled[:border])
    rest = shuffled[border:]
    return sum(row in known for row in rest) / len(rest)


def quartiles(values):
    q = quantiles(values, n=4, method='inclusive')
    return ' / '.join(f'{v:.2f}' for v in q)


def main():
    by_class, by_session = defaultdict(list), defaultdict(list)
    with (OUTPUT / 'windows.csv').open() as stream:
        for row in csv.DictReader(stream):
            vector = tuple(float(row[k]) for k in FEATURES)
            by_class[row['label']].append(vector)
            by_session[row['session_id']].append(vector)

    normal, tunnel = by_class['0'], by_class['1']
    total = len(normal) + len(tunnel)
    print(f'Размечено {total} окон (обычный трафик {len(normal)}, туннелирование {len(tunnel)})')
    print(f'Без метки (wildcard) {len(by_class[""])}')
    distribution = '{:<18} {:>24} {:>24} {:>24}'
    print()
    print(distribution.format('Q1 / медиана / Q3', 'Обычные', 'Туннелирование', 'Wildcard'))
    for i, key in enumerate(FEATURES):
        cells = [quartiles([v[i] for v in group]) for group in (normal, tunnel, by_class[''])]
        print(distribution.format(key, *cells))

    session = '{:<15} {:>6} {:>17} {:>10} {:>7} {:>18}'
    print()
    print(session.format('Запись', 'Окон', 'Разных векторов', '1 запрос', 'С TXT', 'Ошибок разбора'))
    with (OUTPUT / 'counts.csv').open() as stream:
        for row in csv.DictReader(stream):
            name = row['session_id']
            values = by_session[name]
            if len(values) != int(row['windows']) or int(row['frames']) != sum(
                    int(row[k]) for k in ('filtered', 'invalid', 'unfinished', 'used')):
                raise ValueError(f'Число кадров или окон не сходится для {name}')
            single = sum(v[0] == 1 for v in values)
            txt = sum(v[3] > 0 for v in values)
            print(session.format(name, len(values), len(set(values)), single, txt, row['invalid']))

    top, count = Counter(normal).most_common(1)[0]
    print(f'\nСамый частый вектор класса 0   {top}  {count} ({count / len(normal):.2%})')
    print(f'Общих векторов двух классов    {len(set(normal) & set(tunnel))}')
    print(f'Accuracy при постоянном OK     {len(normal) / total:.2%}')
    overlap = repeated_in_random_split(normal + tunnel)
    print(f'Повторы при разбиении 80/20    {overlap:.2%}')


if __name__ == '__main__':
    main()
