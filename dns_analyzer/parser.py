"""Пассивный источник запросов и сигналов времени. См. docs/contract.md."""

from collections.abc import Iterator

from .contracts import Query, Tick


def capture(interface: str) -> Iterator[Query | Tick]:
    """Источник освобождает интерфейс при закрытии генератора."""
    raise NotImplementedError("Блок захвата ещё в разработке")
