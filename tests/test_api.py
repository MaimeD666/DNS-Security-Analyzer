from threading import Event
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.api import create_app
from backend.controller import SessionController
from example_stream import EVENTS


class ApiTests(TestCase):
    def test_web_api(self):
        controller = SessionController()
        client = self.enterContext(TestClient(create_app(controller)))
        page = client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("DNS Security Analyzer", page.text)
        self.assertNotIn('id="duration"', page.text)
        self.assertEqual(client.get("/api/state").json()["state"], "idle")
        for body in ({"source": "bad"}, {"source": "live", "traffic": {"rate": 11}}):
            self.assertEqual(client.post("/api/start", json=body).status_code, 422)

        ready = Event()

        def stream(stop, controls):
            yield from EVENTS
            ready.set()
            stop.wait(3)

        with patch("backend.controller._live", stream), patch("backend.controller.load_scorer") as load:
            live = {"source": "live", "traffic": {"scenario": "normal", "rate": 0}}
            load.side_effect = RuntimeError("Ошибка загрузки весов")
            client.post("/api/start", json=live)
            failed = client.post("/api/stop").json()
            self.assertEqual(failed["state"], "error")
            self.assertEqual(failed["error"], "Ошибка загрузки весов")
            self.assertEqual(failed["results"], [])
            load.side_effect = None
            for value, expected in [(0.499, False), (0.5, True)]:
                ready.clear()
                load.return_value.return_value = value
                start = client.post("/api/start", json=live).json()
                self.assertIsNone(start["error"])
                self.assertEqual(start["results"], [])
                self.assertTrue(ready.wait(2))
                self.assertEqual(client.post("/api/start", json=live).status_code, 409)
                self.assertEqual(client.post("/api/send").status_code, 200)
                traffic = {"scenario": "mixed", "rate": 4}
                self.assertEqual(client.post("/api/traffic", json=traffic).json()["traffic"], traffic)
                self.assertEqual(client.post("/api/send").status_code, 409)
                result = client.post("/api/stop").json()
                self.assertEqual(result["state"], "stopped")
                self.assertEqual(result["results"][0]["suspicious"], expected)
                self.assertEqual(client.post("/api/stop").json(), result)
