"""Проверка офлайн-выборки на искусственных пакетах без сетевого доступа."""

import unittest
from collections import Counter

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from data.fetch_graph import manifest
from data.prepare import FEATURES, question, split_name, windows
from example_stream import EXPECTED_WINDOW


def frame(name='aa.example.test', kind=1, client='192.0.2.10', reply=0, port=53):
    ethernet = Ether(src='00:00:00:00:00:01', dst='00:00:00:00:00:02')
    packet = ethernet / IP(src=client, dst='192.0.2.1') / UDP(dport=port)
    return bytes(packet / DNS(qr=reply, qd=DNSQR(qname=name, qtype=kind)))


class DataTests(unittest.TestCase):
    def test_contract(self):
        self.assertEqual(FEATURES, ['query_count', 'unique_ratio', 'mean_length', 'txt_ratio'])
        frames = [(0, frame(reply=1)), (1, frame()), (2, frame(kind=16)),
                  (3, frame('bbbb.example.test')), (10, frame())]
        stats = Counter()
        self.assertEqual(list(windows(frames, stats)), [(0, EXPECTED_WINDOW.features)])
        self.assertEqual(stats['used'], 3)
        self.assertEqual(stats['unfinished'], 1)

    def test_groups_and_bad_packets(self):
        frames = [(0, frame()), (0, frame(client='192.0.2.20')),
                  (2, frame('another.test')), (3, frame('bad!name.test')),
                  (10, frame(port=5353)), (11, frame(reply=1))]
        stats = Counter()
        result = list(windows(frames, stats))
        self.assertEqual(len(result), 3)
        self.assertTrue(all(x.query_count == 1 for _, x in result))
        self.assertEqual(stats['invalid'], 1)
        self.assertEqual(stats['filtered'], 2)
        self.assertEqual(list(windows([], Counter())), [])

    def test_names(self):
        self.assertEqual(split_name('A.B.Example.CO.UK.'), ('example.co.uk', 'a.b'))
        self.assertEqual(split_name('example.test'), ('example.test', ''))
        self.assertEqual(split_name('test'), ('test', ''))
        self.assertIsNone(question(frame(reply=1)))
        for invalid in ('', 'aa..test', 'x' * 64 + '.test'):
            with self.assertRaises(ValueError):
                split_name(invalid)

    def test_no_duplicate_files_or_mixed_labels(self):
        rows = manifest() + manifest('extra.csv')
        self.assertEqual(len({r['git_blob'] for r in rows}), len(rows))
        for group in {r['group_id'] for r in rows}:
            labels = {r['label'] for r in rows if r['group_id'] == group}
            self.assertEqual(len(labels), 1)
        self.assertEqual({r['label'] for r in rows if r['group_id'] == 'wildcard'}, {''})

    def test_splits_are_disjoint_and_complete(self):
        from models.dataset import GROUPS
        groups = [g for split in GROUPS.values() for g in split]
        self.assertEqual(len(groups), len(set(groups)))
        rows = manifest() + manifest('extra.csv')
        self.assertEqual(set(groups), {r['group_id'] for r in rows if r['label']})
        for split in GROUPS.values():
            self.assertEqual({r['label'] for r in rows if r['group_id'] in split}, {'0', '1'})
        for session in {r['recording'] for r in rows}:
            self.assertEqual(len({r['group_id'] for r in rows if r['recording'] == session}), 1)

    def test_replay_fixture(self):
        import json
        from data.fetch_graph import DATA
        from data.prepare import summarize
        from dns_analyzer.model import load_scorer
        events = [json.loads(line) for line in (DATA / 'demo.jsonl').read_text().splitlines()]
        scorer = load_scorer()
        questions, decisions = [], []
        for event in events:
            if 'client_ip' in event:
                questions.append((event['subdomain'], event['qtype']))
            else:
                decisions.append((event['elapsed'], len(questions), scorer(summarize(questions)) >= 0.5))
                questions.clear()
        self.assertEqual(decisions, [(10, 3, False), (20, 3, True)])
        self.assertFalse(questions)

    def test_linux_cooked_capture(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        import dpkt
        from data.prepare import packets

        ethernet = frame()
        cooked = bytes(14) + ethernet[12:]
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'test.pcap'
            with path.open('wb') as stream:
                writer = dpkt.pcap.Writer(stream, linktype=dpkt.pcap.DLT_LINUX_SLL)
                writer.writepkt(cooked, ts=1)
            with patch('data.prepare.verified_path', return_value=path):
                [(timestamp, decoded)] = packets([{}])
        self.assertEqual(timestamp, 1)
        self.assertEqual(question(decoded), question(ethernet))
