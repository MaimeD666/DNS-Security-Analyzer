"""Разбиение по целым группам. В train добавлены примеры для локального стенда."""

import csv
from collections import defaultdict
from dataclasses import astuple
from itertools import product

from data.fetch_graph import manifest
from data.prepare import FEATURES, OUTPUT, summarize

GROUPS = {
    'train': {'normal', 'ctu6', 'dns-shell', 'iodine', 'dnspot', 'tuns'},
    'validation': {'ctu12', 'dnscat2'},
    'test': {'ctu4', 'dns2tcp-txt', 'ozymandns', 'tcp-over-dns-TXT'},
}


def demo_vectors():
    """Обычные синтетические окна, в том числе с TXT, для тестовой зоны."""
    for n, names, types in product(range(1, 21), [
            ('',), ('www',), ('mail', 'www', 'api'), ('www', 'static', 'cdn', 'api', 'docs'),
            ('account', 'services'), ('www', 'api', 'assets', 'static', 'images', 'cdn', 'mail', '')],
            [(1,), (1, 1, 1, 16), (16,)]):
        items = [(names[i % len(names)], types[i % len(types)]) for i in range(n)]
        yield astuple(summarize(items))


def read_split(part):
    """Вернуть {запись: (метка, список векторов)}. Исключить wildcard без метки."""
    allowed = GROUPS[part]
    sources = {r['recording']: r for r in manifest() + manifest('extra.csv')
               if r['group_id'] in allowed}
    values = defaultdict(list)
    for filename in ('windows.csv', 'extra_windows.csv'):
        with (OUTPUT / filename).open() as stream:
            for row in csv.DictReader(stream):
                name = row['session_id']
                if name not in sources:
                    continue
                metadata = sources[name]
                if row['label'] != metadata['label'] or row['group_id'] != metadata['group_id']:
                    raise ValueError(f'Некорректная метка или группа {name}')
                values[name].append(tuple(float(row[k]) for k in FEATURES))
    if values.keys() != sources.keys():
        raise ValueError(f'Нет окон для {sources.keys() - values.keys()}')
    sessions = {k: (int(sources[k]['label']), v) for k, v in values.items()}
    if part == 'train':
        sessions['synthetic-live'] = (0, sorted(set(demo_vectors())))
    return sessions
