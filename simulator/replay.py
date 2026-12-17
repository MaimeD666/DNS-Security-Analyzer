"""Выдача записанных событий в их исходном темпе."""

import json
import math
from collections.abc import Iterator
from pathlib import Path
from threading import Event
from time import monotonic

from dns_analyzer.contracts import Query, Tick


_FIXTURE = Path(__file__).with_name("fixtures") / "demo.jsonl"
_QUERY_FIELDS = {"elapsed", "client_ip", "base_domain", "subdomain", "qtype"}


def _event(line: str) -> Query | Tick:
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError("Ожидался JSON-объект")
    elapsed = data.get("elapsed")
    if type(elapsed) not in (int, float) or not math.isfinite(elapsed) or elapsed < 0:
        raise ValueError("elapsed должен быть конечным неотрицательным числом")
    if data.keys() == {"elapsed"}:
        return Tick(float(elapsed))
    if data.keys() != _QUERY_FIELDS:
        raise ValueError("Неверные поля Query")
    if any(not isinstance(data[key], str) for key in ("client_ip", "base_domain", "subdomain")):
        raise ValueError("IP, домен и поддомен должны быть строками")
    if type(data["qtype"]) is not int:
        raise ValueError("qtype должен быть целым числом")
    return Query(float(elapsed), data["client_ip"], data["base_domain"], data["subdomain"], data["qtype"])


def replay(stop: Event) -> Iterator[Query | Tick]:
    """Прочитать demo.jsonl по времени записи с прерываемым ожиданием."""
    if stop.is_set():
        return

    started = monotonic()
    previous = 0.0
    with _FIXTURE.open(encoding="utf-8") as fixture:
        for number, line in enumerate(fixture, start=1):
            if stop.is_set():
                return
            try:
                event = _event(line)
                if event.elapsed < previous:
                    raise ValueError("elapsed меньше времени предыдущего события")
            except (ValueError, OverflowError) as error:
                raise ValueError(f"{_FIXTURE.name}:{number}: {error}") from error

            delay = max(0.0, event.elapsed - (monotonic() - started))
            if stop.wait(delay):
                return
            previous = event.elapsed
            yield event
