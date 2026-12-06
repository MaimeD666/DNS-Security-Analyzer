"""Окна по десять секунд для пар (клиент, базовый домен)."""

from .contracts import Query, Window


class WindowBuffer:
    def add(self, query: Query) -> None:
        """Учесть один запрос после advance(query.elapsed)."""
        raise NotImplementedError("Блок признаков ещё в разработке")

    def advance(self, elapsed: float) -> list[Window]:
        """Забрать все завершённые непустые окна ровно один раз."""
        raise NotImplementedError("Блок признаков ещё в разработке")
