import unittest

from dns_analyzer.contracts import FeatureVector, Query, Window
from dns_analyzer.features import WindowBuffer
from example_stream import EVENTS, EXPECTED_WINDOW


class WindowBufferTest(unittest.TestCase):
    def test_o1_example_and_repeated_tick(self):
        buffer = WindowBuffer()
        for query in EVENTS[:-1]:
            self.assertEqual(buffer.advance(query.elapsed), [])
            buffer.add(query)

        windows = buffer.advance(EVENTS[-1].elapsed)
        self.assertEqual(windows, [EXPECTED_WINDOW])
        self.assertEqual(buffer.advance(10.0), [])

    def test_o2_groups_boundary_and_empty_subdomain(self):
        buffer = WindowBuffer()
        first = Query(1.0, "192.0.2.20", "example.test", "", 16)
        second = Query(2.0, "192.0.2.10", "other.test", "a.b", 1)
        third = Query(9.999, "192.0.2.10", "example.test", "xyz", 1)
        boundary = Query(10.0, "192.0.2.10", "example.test", "", 1)

        for query in (first, second, third):
            self.assertEqual(buffer.advance(query.elapsed), [])
            buffer.add(query)

        self.assertEqual(buffer.advance(boundary.elapsed), [
            Window(0, 10, third.client_ip, third.base_domain, FeatureVector(1, 1, 3, 0)),
            Window(0, 10, second.client_ip, second.base_domain, FeatureVector(1, 1, 3, 0)),
            Window(0, 10, first.client_ip, first.base_domain, FeatureVector(1, 1, 0, 1)),
        ])
        buffer.add(boundary)
        self.assertEqual(buffer.advance(19.999), [])
        self.assertEqual(buffer.advance(40.0), [
            Window(10, 20, boundary.client_ip, boundary.base_domain, FeatureVector(1, 1, 0, 0)),
        ])
        self.assertEqual(buffer.advance(40.0), [])

    def test_stop_after_query_at_window_boundary(self):
        buffer = WindowBuffer()
        boundary = Query(10.0, "192.0.2.10", "example.test", "aa", 1)
        queries = 0
        windows = []

        for query in (*EVENTS[:-1], boundary):
            windows.extend(buffer.advance(query.elapsed))
            buffer.add(query)
            queries += 1

        self.assertEqual(queries, 4)
        self.assertEqual(windows, [EXPECTED_WINDOW])
        self.assertEqual(buffer.advance(boundary.elapsed), [])

    def test_multiple_completed_intervals_are_sorted_by_start(self):
        buffer = WindowBuffer()
        for elapsed in (0.0, 8.0, 20.0):
            buffer.add(Query(elapsed, "192.0.2.10", "example.test", "", 1))

        self.assertEqual(
            [(window.start, window.end, window.features.query_count)
             for window in buffer.advance(35.0)],
            [(0, 10, 2), (20, 30, 1)],
        )


if __name__ == "__main__":
    unittest.main()
