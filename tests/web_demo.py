from threading import Lock

from backend.api import create_app


def empty_snapshot(state="idle", source=None):
    return {
        "state": state,
        "source": source,
        "error": None,
        "queries": 0,
        "windows": 0,
        "alerts": 0,
        "results": [],
    }


class DemoController:
    def __init__(self):
        self._lock = Lock()
        self._snapshot = empty_snapshot()

    def start(self, source, traffic=None, duration=0):
        with self._lock:
            if self._snapshot["state"] == "running":
                raise RuntimeError("Сеанс уже запущен.")
            if source == "live":
                self._snapshot = {
                    **empty_snapshot("error", source),
                    "error": "Интерфейс недоступен.",
                }
            else:
                self._snapshot = {
                    **empty_snapshot("running", source),
                    "queries": 7,
                    "windows": 2,
                    "alerts": 1,
                    "results": [
                        {
                            "start": 0,
                            "end": 10,
                            "client_ip": "192.0.2.10",
                            "base_domain": "example.test",
                            "query_count": 4,
                            "unique_ratio": 0.5, "mean_length": 3.0, "txt_ratio": 0.25,
                            "score": 0.499,
                            "suspicious": False,
                        },
                        {
                            "start": 0,
                            "end": 10,
                            "client_ip": "192.0.2.20",
                            "base_domain": "example.test",
                            "query_count": 3,
                            "unique_ratio": 1.0, "mean_length": 10.0, "txt_ratio": 0.0,
                            "score": 0.5,
                            "suspicious": True,
                        },
                    ],
                }
            return self._snapshot

    def stop(self):
        with self._lock:
            if self._snapshot["state"] == "running":
                self._snapshot = {**self._snapshot, "state": "stopped"}
            return self._snapshot

    def snapshot(self):
        with self._lock:
            return self._snapshot


def create_demo_app():
    return create_app(DemoController())
