"""С1 и С2. Настоящие API, контроллер и окна без прав захвата и ожидания 20 с."""

import os
from dataclasses import replace
from threading import Event
from time import monotonic, sleep
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.api import create_app
from backend.controller import SessionController
from dns_analyzer.contracts import Tick
from example_stream import EVENTS, EXPECTED_WINDOW
from main import app


def finished(client):
    deadline = monotonic() + 3
    while monotonic() < deadline:
        state = client.get("/api/state").json()
        if state["state"] != "running":
            return state
        sleep(0.01)
    raise AssertionError("Сеанс не завершился")


class IntegrationTests(TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, DNS_INTERFACE="test0", DNS_SERVER="172.30.53.53"))
        self.controller = SessionController()
        self.client = self.enterContext(TestClient(create_app(self.controller)))

    def start(self, source="replay"):
        response = self.client.post("/api/start", json={"source": source})
        self.assertEqual(response.status_code, 200)
        extra = {}
        if source == "live":
            extra = dict(traffic={"scenario": "normal", "rate": 1}, duration=0, elapsed=0)
        self.assertEqual(response.json(), {
            **extra,
            "state": "running", "source": source, "error": None,
            "queries": 0, "windows": 0, "alerts": 0, "results": [],
        })

    def run_events(self, events, score):
        def replay(stop):
            yield from events

        with patch("backend.controller.replay", replay), patch("backend.controller.load_scorer") as load:
            load.return_value.return_value = score
            self.start()
            snapshot = finished(self.client)
            load.assert_called_once_with()
            return snapshot

    def test_threshold_before_rounding_and_empty_restart(self):
        for window_id, (score, alarm) in enumerate([(0.5, True), (0.499, False)], 1):
            result = self.run_events(EVENTS, score)
            self.assertEqual(result, {
                "state": "stopped", "source": "replay", "error": None,
                "queries": 3, "windows": 1, "alerts": int(alarm),
                "results": [dict(window_id=window_id, start=0, end=10, client_ip="192.0.2.10", base_domain="example.test",
                                 query_count=3, unique_ratio=2/3, mean_length=8/3, txt_ratio=1/3,
                                 score=score, suspicious=alarm)],
            })
        empty = self.run_events([], 0.5)
        self.assertEqual(empty["state"], "stopped")
        self.assertEqual(empty["results"], [])

    def test_stop_at_boundary_and_conflicting_start(self):
        consumed = Event()
        closed = Event()

        def replay(stop):
            try:
                yield from EVENTS[:3]
                yield replace(EVENTS[0], elapsed=10.0)
                consumed.set()
                stop.wait(3)
            finally:
                closed.set()

        with patch("backend.controller.replay", replay), patch("backend.controller.load_scorer") as load:
            load.return_value.return_value = 0.5
            self.start()
            self.assertTrue(consumed.wait(2))
            self.assertEqual(self.client.post("/api/start", json={"source": "live"}).status_code, 409)
            result = self.client.post("/api/stop").json()
            self.assertTrue(closed.is_set())
            self.assertEqual(self.client.post("/api/stop").json(), result)
            self.assertEqual((result["queries"], result["windows"], result["alerts"]), (4, 1, 1))
            self.assertEqual(result["results"][0]["query_count"], 3)
            load.return_value.assert_called_once_with(EXPECTED_WINDOW.features)

    def test_history_is_bounded_and_counters_are_not(self):
        events = [replace(EVENTS[0], elapsed=i * 10) for i in range(101)]
        result = self.run_events([*events, Tick(1010)], 0.5)
        self.assertEqual((result["queries"], result["windows"], result["alerts"]), (101, 101, 101))
        self.assertEqual([row["start"] for row in result["results"]], list(range(10, 1010, 10)))
        self.assertEqual(self.client.get("/api/windows/1/queries").status_code, 404)
        self.assertEqual(len(self.client.get("/api/windows/2/queries").json()), 1)

    def test_details_by_client_domain_and_window(self):
        first = EVENTS[0]
        events = [first, replace(first, client_ip="192.0.2.20"),
                  replace(first, base_domain="other.test"), *EVENTS[1:3],
                  replace(first, elapsed=10.0, subdomain=""), Tick(20)]
        result = self.run_events(events, 0.5)
        self.assertEqual(len(result["results"]), 4)
        self.client.post("/api/stop")
        for row in result["results"]:
            path = f"/api/windows/{row['window_id']}/queries"
            response = self.client.get(path)
            self.assertEqual(response.headers["cache-control"], "no-store")
            expected = [vars(q) for q in events[:-1] if row["start"] <= q.elapsed < row["end"]
                        and q.client_ip == row["client_ip"] and q.base_domain == row["base_domain"]]
            self.assertEqual(response.json(), expected)
            self.assertEqual(len(expected), row["query_count"])
        self.run_events(events, 0.5)
        self.assertEqual(self.client.get(path).status_code, 404)

    def test_invalid_scores_and_restart(self):
        for value in (float("nan"), -1, 1.1, float("inf")):
            with self.subTest(value=value):
                result = self.run_events(EVENTS, value)
                self.assertEqual(result["state"], "error")
                self.assertIn("Оценка", result["error"])
                self.assertEqual(result["results"], [])
                self.assertEqual(result["windows"], 0)
        self.assertEqual(self.run_events(EVENTS, 0.5)["state"], "stopped")

    def test_load_failure_precedes_capture(self):
        with patch("backend.controller.load_scorer", side_effect=RuntimeError("Нет весов")), \
                patch("backend.controller.capture") as capture:
            self.start("live")
            result = finished(self.client)
            self.assertEqual(result["error"], "Нет весов")
            capture.assert_not_called()

    def test_auto_capture_refuses_route_via_gateway(self):
        with patch.dict(os.environ, DNS_INTERFACE="auto"), \
                patch("backend.controller.conf.route.route", return_value=("eth1", "172.20.0.2", "172.20.0.1")), \
                patch("backend.controller.capture") as capture:
            self.start("live")
            result = finished(self.client)
            self.assertEqual(result["state"], "error")
            self.assertIn("CoreDNS", result["error"])
            capture.assert_not_called()

    def test_capture_failure_precedes_sender(self):
        def unavailable(interface):
            raise OSError("Нет интерфейса")
            yield

        with patch("backend.controller.capture", unavailable), patch("backend.controller.generate") as sender:
            self.start("live")
            result = finished(self.client)
            self.assertEqual(result["state"], "error")
            self.assertEqual(result["error"], "Нет интерфейса")
            sender.assert_not_called()
        self.assertEqual(self.run_events(EVENTS, 0.5)["state"], "stopped")

    def test_live_cleanup_on_generator_or_model_failure(self):
        for failure in ("Ошибка генератора", "Ошибка модели"):
            with self.subTest(failure=failure):
                started, closed, exited = Event(), Event(), Event()

                def capture(interface):
                    try:
                        yield Tick(0)
                        if not started.wait(2):
                            raise TimeoutError("Не запущен генератор")
                        yield from EVENTS
                    finally:
                        closed.set()

                def generate(server, stop, controls, elapsed):
                    try:
                        started.set()
                        if failure == "Ошибка генератора":
                            raise OSError(failure)
                        stop.wait(3)
                    finally:
                        exited.set()

                with patch("backend.controller.capture", capture), patch("backend.controller.generate", generate), \
                        patch("backend.controller.load_scorer") as load:
                    load.return_value.side_effect = RuntimeError("Ошибка модели")
                    self.start("live")
                    result = finished(self.client)
                    self.assertEqual(result["state"], "error")
                    self.assertEqual(result["error"], failure)
                    self.assertEqual(result["results"], [])
                    self.assertTrue(closed.is_set() and exited.is_set())
        self.assertEqual(self.run_events(EVENTS, 0.5)["state"], "stopped")

    def test_app_replay_with_real_weights_and_accelerated_clock(self):
        with TestClient(app) as client, patch("simulator.replay.monotonic", side_effect=range(0, 200, 21)):
            self.assertEqual(client.post("/api/start", json={"source": "replay"}).status_code, 200)
            result = finished(client)
            self.assertEqual(result["state"], "stopped")
            self.assertEqual((result["queries"], result["windows"], result["alerts"]), (6, 2, 1))
            self.assertEqual([r["suspicious"] for r in result["results"]], [False, True])

    def test_control_validation(self):
        for body in ({"source": "live", "traffic": {"scenario": "unknown"}},
                     {"source": "live", "traffic": {"rate": 11}},
                     {"source": "live", "traffic": {"rate": -1}},
                     {"source": "live", "duration": 12},
                     {"source": "replay", "traffic": {"rate": 1}}):
            self.assertEqual(self.client.post("/api/start", json=body).status_code, 422)
        self.assertEqual(self.client.post("/api/traffic", json={"rate": 1}).status_code, 409)
        self.assertEqual(self.client.post("/api/send").status_code, 409)

    def test_live_controls_and_timed_window(self):
        ready, resume = Event(), Event()

        def live(stop, controls):
            ready.set()
            resume.wait(2)
            yield from EVENTS[:3]
            yield replace(EVENTS[0], elapsed=10.01)

        with patch("backend.controller._live", live):
            body = dict(source="live", traffic=dict(scenario="normal", rate=0), duration=10)
            state = self.client.post("/api/start", json=body).json()
            self.assertEqual(state["traffic"], body["traffic"])
            self.assertTrue(ready.wait(1))
            self.assertEqual(self.client.post("/api/send").status_code, 200)
            self.assertEqual(self.controller._controls(), ("normal", 0, True))
            self.assertEqual(self.controller._controls(), ("normal", 0, False))
            change = dict(scenario="mixed", rate=4)
            self.assertEqual(self.client.post("/api/traffic", json=change).json()["traffic"], change)
            self.assertEqual(self.client.post("/api/send").status_code, 409)
            resume.set()
            result = finished(self.client)
            self.assertEqual((result["state"], result["elapsed"]), ("stopped", 10))
            self.assertEqual((result["queries"], result["windows"]), (3, 1))
