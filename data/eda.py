"""Сводка EDA без обучения модели. Запуск из корня проекта через python -m data.eda."""

import csv
from collections import Counter, defaultdict
from random import Random
from statistics import quantiles

from data.prepare import FEATURES, OUTPUT


def repeated_in_random_split(rows):
    # Только демонстрация риска. Не использовать такое разделение для оценки модели.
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
    print('# Первое исследование GraphTunnel\n')
    print(f'Размечено {total} окон. Обычных {len(normal)}, с меткой туннелирования '
          f'{len(tunnel)}. Отдельно изучены {len(by_class[""])} окон wildcard без метки.\n')
    print('## Распределения\n')
    print('Три числа в ячейке — нижний квартиль, медиана и верхний квартиль. '
          'Между первым и третьим значениями находится центральная половина наблюдений.\n')
    print('| Признак | Обычные | Туннелирование | Wildcard |')
    print('|---|---:|---:|---:|')
    for i, key in enumerate(FEATURES):
        cells = [quartiles([v[i] for v in by_class[k]]) for k in ('0', '1', '')]
        print('|', key, '|', ' | '.join(cells), '|')

    print('\n## Что скрывается за медианами\n')
    print('| Запись | Окон | Разных векторов | С одним запросом | С TXT | Некорректных кадров |')
    print('|---|---:|---:|---:|---:|---:|')
    with (OUTPUT / 'counts.csv').open() as stream:
        for row in csv.DictReader(stream):
            name = row['session_id']
            values = by_session[name]
            if len(values) != int(row['windows']) or int(row['frames']) != sum(
                    int(row[k]) for k in ('filtered', 'invalid', 'unfinished', 'used')):
                raise ValueError(f'Число кадров или окон не сходится для {name}')
            print(f'| {name} | {len(values)} | {len(set(values))} | '
                  f'{sum(v[0] == 1 for v in values)} | {sum(v[3] > 0 for v in values)} | '
                  f'{row["invalid"]} |')

    top, count = Counter(normal).most_common(1)[0]
    print('\n## Ограничения выборки\n')
    print(f'- Один вектор `{top}` встречается {count} раз среди обычных окон '
          f'({count / len(normal):.2%}). Число разных векторов, общих для двух '
          f'размеченных классов, равно {len(set(normal) & set(tunnel))}.')
    print(f'- Если всегда отвечать OK, доля верных ответов составит {len(normal) / total:.2%}, '
          'а полнота обнаружения будет нулевой.')
    print(f'- В демонстрационном случайном разбиении строк 80/20 (seed 42) '
          f'у {repeated_in_random_split(normal + tunnel):.2%} строк меньшей части есть '
          'точный двойник по четырём признакам в большей. Совпадение признаков возможно '
          'даже у разных клиентов. Этот опыт не измеряет качество модели.')
    print('- Начальные фрагменты normal представляют одну запись. Для проверки переноса '
          'на другую сеть нужны независимые обычные сеансы, в том числе с TXT и '
          'повторными запросами. Окна wildcard не включены в расчёты по двум классам.')
    print('- В записях iodine часть имён не декодируется. Статистика учитывает только '
          'доступные анализатору запросы. Подробный учёт по файлам есть в counts.csv.')


if __name__ == '__main__':
    main()
