"""Адаптер нейросети. Способ получения модели выбирает владелец блока."""

from collections.abc import Callable

from .contracts import FeatureVector


def load_scorer() -> Callable[[FeatureVector], float]:
    """Подготовить модель один раз и вернуть функцию оценки окна."""
    raise NotImplementedError("Нейросетевой анализатор ещё в разработке")
