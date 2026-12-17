"""Окна по десять секунд для пар (клиент, базовый домен)."""

from dataclasses import dataclass, field

from .contracts import FeatureVector, Query, Window


WINDOW_SECONDS = 10
TXT = 16


@dataclass
class _Counts:
    queries: int = 0
    subdomains: set[str] = field(default_factory=set)
    total_length: int = 0
    txt: int = 0


class WindowBuffer:
    def __init__(self) -> None:
        self._groups: dict[tuple[int, str, str], _Counts] = {}

    def add(self, query: Query) -> None:
        """Учесть один запрос после advance(query.elapsed)."""
        start = int(query.elapsed // WINDOW_SECONDS) * WINDOW_SECONDS
        key = (start, query.client_ip, query.base_domain)
        counts = self._groups.get(key)
        if counts is None:
            counts = self._groups[key] = _Counts()

        counts.queries += 1
        counts.subdomains.add(query.subdomain)
        counts.total_length += len(query.subdomain)
        counts.txt += query.qtype == TXT

    def advance(self, elapsed: float) -> list[Window]:
        """Забрать все завершённые непустые окна ровно один раз."""
        closed = sorted(
            key for key in self._groups if key[0] + WINDOW_SECONDS <= elapsed
        )
        windows = []
        for start, client_ip, base_domain in closed:
            counts = self._groups.pop((start, client_ip, base_domain))
            n = counts.queries
            features = FeatureVector(
                n, len(counts.subdomains) / n, counts.total_length / n, counts.txt / n
            )
            windows.append(Window(start, start + WINDOW_SECONDS, client_ip, base_domain, features))
        return windows
