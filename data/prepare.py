"""Офлайн-подготовка GraphTunnel и CTU по контракту десятисекундных окон."""

import csv
import re
import struct
from collections import Counter, defaultdict
from dataclasses import astuple, fields
from itertools import groupby

import dpkt
from tldextract import TLDExtract

from data.fetch_graph import DATA, manifest, verified_path
from dns_analyzer.contracts import FeatureVector

FEATURES = [field.name for field in fields(FeatureVector)]
OUTPUT = DATA / 'features'
extract = TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
LABEL = re.compile(r'[a-z0-9_-]{1,63}')


def split_name(name):
    name = name.removesuffix('.').lower()
    parts = name.split('.')
    if len(name) > 253 or not all(LABEL.fullmatch(s) for s in parts):
        raise ValueError('Недопустимое имя')
    result = extract(name)
    if result.suffix:
        base = result.top_domain_under_public_suffix or name
    else:
        base = '.'.join(parts[-2:])
    return base, name[:-len(base) - 1]


def question(frame):
    ip = dpkt.ethernet.Ethernet(frame).data
    if not isinstance(ip, dpkt.ip.IP) or ip.mf or ip.offset:
        return None
    udp = ip.data
    if not isinstance(udp, dpkt.udp.UDP) or udp.dport != 53:
        return None
    # В заголовке DNS читаем QR и число вопросов. Нужен только первый вопрос.
    flags, count = struct.unpack_from('!HH', udp.data, 2)
    if flags & 0x8000 or not count:
        return None
    q, _ = dpkt.dns.DNS().unpack_q(udp.data, 12)
    base, sub = split_name(q.name)
    return ip.src, base, sub, q.type


def packets(rows):
    for row in rows:
        path = verified_path(row)
        with path.open('rb') as stream:
            reader = dpkt.pcap.UniversalReader(stream)
            if reader.datalink() == dpkt.pcap.DLT_EN10MB:
                yield from reader
            elif reader.datalink() == dpkt.pcap.DLT_LINUX_SLL:
                # В SLL v1 поле EtherType начинается со смещения 14.
                # Для общего разбора заменяем первые 14 байт двумя нулевыми MAC.
                for timestamp, frame in reader:
                    if len(frame) < 16:
                        raise ValueError(f'Неполный заголовок SLL в {path}')
                    yield timestamp, bytes(12) + frame[14:]
            else:
                raise ValueError(f'Неизвестный тип канального уровня в {path}')


def summarize(questions):
    n = len(questions)
    return FeatureVector(n, len({sub for sub, _ in questions}) / n,
                         sum(len(sub) for sub, _ in questions) / n,
                         sum(kind == 16 for _, kind in questions) / n)


def windows(frames, stats):
    """Отсчёт от первого кадра. Последнее неполное окно не выдаём."""
    start = end = None
    groups = defaultdict(list)
    for timestamp, frame in frames:
        stats['frames'] += 1
        # В выбранных записях точность до микросекунд.
        now = round(timestamp * 1_000_000)
        if start is None:
            start = end = now
        end = max(end, now)
        try:
            event = question(frame)
        except (dpkt.UnpackError, struct.error, ValueError, IndexError):
            stats['invalid'] += 1
            continue
        if event is None:
            stats['filtered'] += 1
            continue
        client, domain, sub, kind = event
        index = (now - start) // 10_000_000
        if index < 0:
            raise ValueError('Кадр раньше начала записи')
        groups[index, client, domain].append((sub, kind))
    for (index, _, _), items in sorted(groups.items()):
        if start + (index + 1) * 10_000_000 > end:
            stats['unfinished'] += len(items)
            continue
        stats['used'] += len(items)
        stats['windows'] += 1
        yield index * 10, summarize(items)


def prepare(records, prefix=""):
    OUTPUT.mkdir(exist_ok=True)
    records = sorted(records, key=lambda row: row['recording'])
    with (OUTPUT / f'{prefix}windows.csv').open('w', newline='') as out, \
            (OUTPUT / f'{prefix}counts.csv').open('w', newline='') as log:
        writer = csv.writer(out)
        writer.writerow(['group_id', 'session_id', 'start', *FEATURES, 'label'])
        counts = csv.writer(log)
        keys = ['frames', 'filtered', 'invalid', 'unfinished', 'used', 'windows']
        counts.writerow(['session_id', *keys])
        for name, rows in groupby(records, lambda row: row['recording']):
            parts = list(rows)
            (group, label), = {(r['group_id'], r['label']) for r in parts}
            stats = Counter()
            for start, vector in windows(packets(parts), stats):
                writer.writerow([group, name, start, *astuple(vector), label])
            counts.writerow([name, *(stats[key] for key in keys)])
            print(name, dict(stats), flush=True)


if __name__ == '__main__':
    prepare(manifest())
    prepare(manifest('extra.csv'), 'extra_')
