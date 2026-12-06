"""Терминальный интерфейс. Аргументы и формат строк описаны в docs/contract.md."""

import argparse

from .contracts import Verdict


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Анализ DNS-туннелирования в реальном времени")
    parser.add_argument("--interface", required=True, help="имя сетевого интерфейса")
    return parser.parse_args(argv)


def show_verdict(verdict: Verdict) -> None:
    raise NotImplementedError("Вывод результата ещё в разработке")


def show_summary(queries: int, windows: int, alerts: int) -> None:
    raise NotImplementedError("Вывод итогов ещё в разработке")
