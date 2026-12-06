"""Общий ручной пример из docs/contract.md для независимой разработки."""

from dns_analyzer.contracts import FeatureVector, Query, Tick, Verdict, Window


EVENTS = (
    Query(1.0, "192.0.2.10", "example.test", "aa", 1),
    Query(2.0, "192.0.2.10", "example.test", "aa", 16),
    Query(3.0, "192.0.2.10", "example.test", "bbbb", 1),
    Tick(10.0),
)

EXPECTED_WINDOW = Window(
    0, 10, "192.0.2.10", "example.test", FeatureVector(3, 2 / 3, 8 / 3, 1 / 3)
)
EXAMPLE_VERDICT = Verdict(EXPECTED_WINDOW, 0.5, True)
