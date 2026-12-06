"""Точка сборки потока захвата, расчёта признаков, модели и CLI."""

import sys

from dns_analyzer.report import parse_args


def main() -> int:
    parse_args()
    print("Захват и анализ в разработке. План сборки приведён в docs/contract.md.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
