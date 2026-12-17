"""С3. Проверка уже запущенного Compose через HTTP. Запускать отдельно от unittest."""

import json
from time import monotonic, sleep
from urllib.request import Request, urlopen


URL = "http://127.0.0.1:8000/"


def api(action, source=None):
    data = None if action == "state" else b""
    if source:
        data = json.dumps({"source": source}).encode()
    request = Request(URL + "api/" + action, data, {"Content-Type": "application/json"})
    with urlopen(request, timeout=5) as response:
        return json.load(response)


def check_session(source):
    start = api("start", source)
    try:
        assert start["source"] == source and start["state"] == "running", start
        assert not start["results"] and not any(start[k] for k in ("queries", "windows", "alerts"))
        deadline = monotonic() + 30
        while monotonic() < deadline:
            state = api("state")
            assert state["source"] == source and not state["error"], state
            if source == "live" and state["windows"]:
                assert state["state"] == "running", state
                assert any(row["client_ip"] == "172.30.53.10" and row["base_domain"] == "example.test"
                           for row in state["results"]), state
                break
            if source == "replay" and state["state"] == "stopped":
                assert (state["queries"], state["windows"], state["alerts"]) == (6, 2, 1), state
                assert [r["suspicious"] for r in state["results"]] == [False, True], state
                break
            sleep(0.5)
        else:
            raise TimeoutError(state)
    finally:
        stopped = api("stop")
    sleep(1.2)
    assert stopped["state"] == "stopped" and api("state") == stopped, stopped
    for row in stopped["results"]:
        assert 0 <= row["score"] <= 1 and row["suspicious"] == (row["score"] >= 0.5), row
    print(json.dumps(stopped, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    with urlopen(URL, timeout=5) as page:
        assert b"DNS Security Analyzer" in page.read()
    if api("state")["state"] == "running":
        raise RuntimeError("Уже идёт сеанс. Сначала остановите его в панели.")
    check_session("live")
    check_session("replay")
