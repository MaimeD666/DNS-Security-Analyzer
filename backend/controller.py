"""Один сеанс анализа на процесс. HTTP-команды и чтение снимков независимы."""

import os
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from math import isfinite
from threading import Event, Lock, Thread

from scapy.all import conf

from dns_analyzer.contracts import Query, Verdict
from dns_analyzer.features import WindowBuffer
from dns_analyzer.model import load_scorer
from dns_analyzer.parser import capture
from simulator.generator import generate
from simulator.replay import replay

from .api import Snapshot, Source


def _live(stop: Event):
    interface = os.getenv("DNS_INTERFACE")
    server = os.getenv("DNS_SERVER")
    if not interface or not server:
        raise RuntimeError("Для LIVE запустите стенд Docker Compose.")

    if interface == "auto":
        # Порядок интерфейсов Docker зависит от версии движка и имён сетей.
        interface, _, gateway = conf.route.route(server)
        if gateway != "0.0.0.0" or interface == "lo":
            raise RuntimeError("CoreDNS недоступен напрямую в сети стенда.")

    # Первое чтение действительно открывает сокет. До него ничего не отправляем.
    with closing(capture(interface)) as packets:
        first = next(packets, None)
        if first is None or stop.is_set():
            return
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="dns-generator") as pool:
            sender = pool.submit(generate, server, stop)
            sender.add_done_callback(lambda _: stop.set())
            try:
                yield first
                while not stop.is_set():
                    event = next(packets, None)
                    if event is None:
                        break
                    yield event
            finally:
                stop.set()
                sender.result()  # Передать ошибку генератора владельцу сеанса.


class SessionController:
    def __init__(self):
        # Во время join поток анализа должен иметь доступ к снимку.
        self._commands = Lock()
        self._lock = Lock()
        self._worker = None
        self._stop = Event()
        self._results = deque(maxlen=100)
        self._reset(None)

    def _reset(self, source):
        self._state = "idle" if source is None else "running"
        self._source = source
        self._error = None
        self._queries = self._windows = self._alerts = 0
        self._results.clear()

    def snapshot(self) -> Snapshot:
        with self._lock:
            return dict(
                state=self._state, source=self._source, error=self._error,
                queries=self._queries, windows=self._windows, alerts=self._alerts,
                results=[row.copy() for row in self._results],
            )

    def start(self, source: Source) -> Snapshot:
        with self._commands:
            with self._lock:
                if self._state == "running":
                    raise RuntimeError("Сеанс уже запущен.")
            if self._worker is not None:
                self._worker.join()
            self._stop.clear()
            with self._lock:
                self._reset(source)
            initial = self.snapshot()
            self._worker = Thread(target=self._run, args=(source,), name="dns-analysis")
            self._worker.start()
            return initial

    def stop(self) -> Snapshot:
        with self._commands:
            self._stop.set()
            if self._worker is not None:
                self._worker.join()
                self._worker = None
            return self.snapshot()

    def _run(self, source: Source):
        error = None
        try:
            score = load_scorer()
            buffer = WindowBuffer()
            stream = _live(self._stop) if source == "live" else replay(self._stop)
            with closing(stream):
                for event in stream:
                    if self._stop.is_set():
                        break
                    for window in buffer.advance(event.elapsed):
                        value = score(window.features)
                        if not isfinite(value) or not 0 <= value <= 1:
                            raise ValueError("Оценка модели должна быть конечной и лежать в [0, 1].")
                        self._record(Verdict(window, value, value >= 0.5))
                    if isinstance(event, Query):
                        buffer.add(event)
                        with self._lock:
                            self._queries += 1
        except Exception as exc:
            # Граница фонового потока. Оператор должен видеть причину сбоя.
            error = str(exc) or type(exc).__name__
        finally:
            self._stop.set()
            with self._lock:
                self._error = error
                self._state = "error" if error else "stopped"

    def _record(self, verdict: Verdict):
        window = verdict.window
        with self._lock:
            self._windows += 1
            self._alerts += int(verdict.suspicious)
            self._results.append(dict(
                start=window.start, end=window.end, client_ip=window.client_ip,
                base_domain=window.base_domain, query_count=window.features.query_count,
                score=verdict.score, suspicious=verdict.suspicious,
            ))
