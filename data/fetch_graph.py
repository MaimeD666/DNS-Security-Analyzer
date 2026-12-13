"""Скачать только записи из манифеста GraphTunnel, сверить Git blob каждого файла."""

import csv
import hashlib
from pathlib import Path
from urllib.request import urlopen

DATA = Path(__file__).resolve().parent
REV = 'e3dccb8a9481cc984592bcc6a018a376dc8e5fac'
URL = f'https://raw.githubusercontent.com/ggyggy666/DNS-Tunnel-Datasets/{REV}/'


def manifest():
    with (DATA / 'graph.csv').open() as stream:
        return list(csv.DictReader(stream))


def verified_path(row, download=False):
    path = DATA / 'raw' / row['path']
    if path.exists():
        content = path.read_bytes()
    elif download:
        print('Загрузка', row['path'], flush=True)
        with urlopen(URL + row['path'], timeout=60) as response:
            content = response.read()
    else:
        raise FileNotFoundError(f'{path} отсутствует. Запустите python -m data.fetch_graph')
    header = f'blob {len(content)}\0'.encode()
    if hashlib.sha1(header + content).hexdigest() != row['git_blob']:
        raise ValueError(f'Контрольная сумма не совпала для {path}')
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return path


if __name__ == '__main__':
    for record in manifest():
        verified_path(record, download=True)
