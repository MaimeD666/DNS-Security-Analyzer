from unittest import TestCase

from data.fetch_graph import manifest
from data.prepare import FEATURES, summarize
from example_stream import EVENTS, EXPECTED_WINDOW
from models.dataset import GROUPS


class DataTests(TestCase):
    def test_dataset(self):
        rows = manifest() + manifest("extra.csv")
        self.assertEqual(len({r["git_blob"] for r in rows}), len(rows))
        groups = [group for split in GROUPS.values() for group in split]
        self.assertEqual(len(groups), len(set(groups)))
        self.assertEqual(set(groups), {r["group_id"] for r in rows if r["label"]})
        for split in GROUPS.values():
            self.assertEqual({r["label"] for r in rows if r["group_id"] in split}, {"0", "1"})
        for group in groups:
            self.assertEqual(len({r["label"] for r in rows if r["group_id"] == group}), 1)
        for name in {r["recording"] for r in rows}:
            self.assertEqual(len({r["group_id"] for r in rows if r["recording"] == name}), 1)

        self.assertEqual(FEATURES, ["query_count", "unique_ratio", "mean_length", "txt_ratio"])
        questions = [(q.subdomain, q.qtype) for q in EVENTS[:3]]
        self.assertEqual(summarize(questions), EXPECTED_WINDOW.features)
