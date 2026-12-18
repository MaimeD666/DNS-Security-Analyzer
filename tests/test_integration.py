import os
from time import monotonic, sleep
from unittest import TestCase

import httpx2
from fastapi.testclient import TestClient

from backend.api import create_app
from backend.controller import SessionController


class StandTests(TestCase):
    url = None

    def setUp(self):
        if self.url:
            client = httpx2.Client(base_url=self.url, trust_env=False)
        else:
            client = TestClient(create_app(SessionController()))
        self.client = self.enterContext(client)
        self.assertIn("DNS Security Analyzer", self.client.get("/").text)

    def session(self, source, **options):
        start = self.client.post("/api/start", json=dict(source=source, **options))
        self.assertEqual(start.status_code, 200, start.text)
        try:
            self.assertEqual(start.json()["results"], [])
            deadline = monotonic() + 30
            while monotonic() < deadline:
                state = self.client.get("/api/state").json()
                self.assertEqual(state["source"], source)
                self.assertIsNone(state["error"])
                if source == "live" and state["windows"] >= 2:
                    self.assertEqual(state["state"], "running")
                    break
                if state["state"] == "stopped":
                    self.assertEqual(source, "replay")
                    break
                sleep(0.25)
            else:
                self.fail(f"{source} не завершил два окна за 30 с")
        finally:
            result = self.client.post("/api/stop").json()

        self.assertEqual(result["state"], "stopped")
        self.assertEqual(self.client.get("/api/state").json(), result)
        self.assertEqual((result["windows"], result["alerts"]), (2, 1))
        decisions = [r["suspicious"] for r in result["results"]]
        self.assertEqual(decisions, [False, True])
        self.summary = f'{result["queries"]} запр.  ' + " → ".join("ALERT" if d else "OK" for d in decisions)
        for row in result["results"]:
            self.assertTrue(0 <= row["score"] <= 1)
            self.assertEqual(row["suspicious"], row["score"] >= 0.5)
            path = f"/api/windows/{row['window_id']}/queries"
            queries = self.client.get(path).json()
            self.assertEqual(len(queries), row["query_count"])
            for q in queries:
                self.assertEqual(q["client_ip"], row["client_ip"])
                self.assertEqual(q["base_domain"], "example.test")
                self.assertTrue(row["start"] <= q["elapsed"] < row["end"])
        return result

    def test_live(self):
        if not self.url and not os.getenv("DNS_SERVER"):
            self.skipTest("Для LIVE нужен Docker Compose или tests/check_stand.py")
        result = self.session("live", traffic={"scenario": "mixed", "rate": 3})
        first, second = result["results"]
        self.assertEqual(first["client_ip"], "172.30.53.10")
        for row in (first, second):
            self.assertTrue(20 <= row["query_count"] <= 32, row)
        self.assertLess(first["unique_ratio"], second["unique_ratio"])
        self.assertLess(first["mean_length"], second["mean_length"])

    def test_replay(self):
        result = self.session("replay")
        self.assertEqual(result["queries"], 6)
        self.assertEqual([r["query_count"] for r in result["results"]], [3, 3])
        self.assertEqual(result["results"][0]["client_ip"], "192.0.2.10")
