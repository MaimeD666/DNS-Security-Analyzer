from dataclasses import replace
from unittest import TestCase

from dns_analyzer.contracts import FeatureVector
from dns_analyzer.features import WindowBuffer
from example_stream import EVENTS, EXPECTED_WINDOW


class FeatureTests(TestCase):
    def test_feature_extraction(self):
        buffer = WindowBuffer()
        first = EVENTS[0]
        for query in (*EVENTS[:3], replace(first, client_ip="192.0.2.20", elapsed=4),
                      replace(first, base_domain="other.test", elapsed=5)):
            self.assertEqual(buffer.advance(query.elapsed), [])
            buffer.add(query)

        windows = buffer.advance(10)
        self.assertEqual(len(windows), 3)
        self.assertEqual(windows[0], EXPECTED_WINDOW)
        self.assertEqual(windows[1].base_domain, "other.test")
        self.assertEqual(windows[2].client_ip, "192.0.2.20")

        buffer.add(replace(first, elapsed=10, subdomain=""))
        self.assertEqual(buffer.advance(10), [])
        second, = buffer.advance(20)
        self.assertEqual(second.start, 10)
        self.assertEqual(second.features, FeatureVector(1, 1, 0, 0))
        self.assertEqual(buffer.advance(30), [])
