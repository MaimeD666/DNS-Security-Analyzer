"""Проверки HTTP-контракта без источника DNS и модели."""

from copy import deepcopy
from unittest import TestCase

from fastapi.testclient import TestClient

from backend.api import create_app
from example_stream import EXAMPLE_VERDICT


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


class StubController:
    def __init__(self):
        self.state = empty_snapshot()
        self.calls = []

    def start(self, source):
        self.calls.append(("start", source))
        if self.state["state"] == "running":
            raise RuntimeError("Сеанс уже запущен.")
        self.state = empty_snapshot("running", source)
        return deepcopy(self.state)

    def stop(self):
        self.calls.append(("stop",))
        if self.state["state"] == "running":
            self.state["state"] = "stopped"
        return deepcopy(self.state)

    def snapshot(self):
        self.calls.append(("snapshot",))
        return deepcopy(self.state)


class WebApiTests(TestCase):
    def setUp(self):
        self.controller = StubController()
        self.client = self.enterContext(TestClient(create_app(self.controller)))

    def assert_snapshot(self, response, expected):
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), expected)

    def test_index_returns_html_without_accessing_controller(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "text/html; charset=utf-8")
        self.assertIn("<title>DNS Security Analyzer</title>", response.text)
        self.assertIn('<option value="live">LIVE</option>', response.text)
        self.assertIn('<option value="replay">REPLAY</option>', response.text)
        self.assertEqual(self.controller.calls, [])

    def test_initial_state(self):
        response = self.client.get("/api/state")

        self.assert_snapshot(response, empty_snapshot())
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(self.controller.calls, [("snapshot",)])

    def test_invalid_start_is_rejected_before_calling_controller(self):
        invalid_bodies = (None, {}, {"source": "LIVE"}, {"source": "pcap"}, {"source": 1}, {"source": None})
        for body in invalid_bodies:
            with self.subTest(body=body):
                response = self.client.post("/api/start", json=body)
                self.assertEqual(response.status_code, 422, response.text)

        self.assertEqual(self.controller.calls, [])

    def test_start_conflict_repeated_stop_and_new_source(self):
        response = self.client.post("/api/start", json={"source": "replay"})
        self.assert_snapshot(response, empty_snapshot("running", "replay"))
        self.assertEqual(self.controller.calls, [("start", "replay")])

        response = self.client.post("/api/start", json={"source": "live"})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json(), {"detail": "Сеанс уже запущен."})
        self.assertEqual(self.controller.state, empty_snapshot("running", "replay"))

        window = EXAMPLE_VERDICT.window
        result = {
            "start": window.start,
            "end": window.end,
            "client_ip": window.client_ip,
            "base_domain": window.base_domain,
            "query_count": window.features.query_count,
            "score": EXAMPLE_VERDICT.score,
            "suspicious": EXAMPLE_VERDICT.suspicious,
        }
        self.controller.state.update(queries=4, windows=1, alerts=1, results=[result])
        expected = {
            "state": "stopped",
            "source": "replay",
            "error": None,
            "queries": 4,
            "windows": 1,
            "alerts": 1,
            "results": [result],
        }
        self.assert_snapshot(self.client.post("/api/stop"), expected)
        self.assert_snapshot(self.client.post("/api/stop"), expected)
        self.assert_snapshot(self.client.get("/api/state"), expected)

        response = self.client.post("/api/start", json={"source": "live"})
        self.assert_snapshot(response, empty_snapshot("running", "live"))

    def test_state_preserves_error_and_unrounded_score(self):
        expected = {
            **empty_snapshot("error", "live"),
            "error": "Интерфейс недоступен.",
            "queries": 3,
            "windows": 1,
            "results": [{
                "start": 0,
                "end": 10,
                "client_ip": "192.0.2.10",
                "base_domain": "example.test",
                "query_count": 3,
                "score": 0.499,
                "suspicious": False,
            }],
        }
        self.controller.state = deepcopy(expected)

        self.assert_snapshot(self.client.get("/api/state"), expected)

    def test_start_replay_after_live_error_clears_previous_session(self):
        self.assert_snapshot(
            self.client.post("/api/start", json={"source": "live"}),
            empty_snapshot("running", "live"),
        )

        # Подставной контроллер имитирует сбой фонового захвата после первого окна.
        failed_snapshot = {
            "state": "error",
            "source": "live",
            "error": "Интерфейс недоступен.",
            "queries": 4,
            "windows": 1,
            "alerts": 1,
            "results": [{
                "start": 0,
                "end": 10,
                "client_ip": "192.0.2.10",
                "base_domain": "example.test",
                "query_count": 3,
                "score": 0.5,
                "suspicious": True,
            }],
        }
        self.controller.state = deepcopy(failed_snapshot)
        self.assert_snapshot(self.client.get("/api/state"), failed_snapshot)

        expected = empty_snapshot("running", "replay")
        self.assert_snapshot(self.client.post("/api/start", json={"source": "replay"}), expected)
        self.assert_snapshot(self.client.get("/api/state"), expected)

    def test_lifespan_stops_active_session(self):
        controller = StubController()
        with TestClient(create_app(controller)) as client:
            self.assert_snapshot(
                client.post("/api/start", json={"source": "live"}),
                empty_snapshot("running", "live"),
            )
            self.assertEqual(controller.calls, [("start", "live")])

        self.assertEqual(controller.calls, [("start", "live"), ("stop",)])
        self.assertEqual(controller.state, empty_snapshot("stopped", "live"))
