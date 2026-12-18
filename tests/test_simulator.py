import json
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import Mock, call, patch

from dns_analyzer.contracts import FeatureVector, Query, Tick
from dns_analyzer.features import WindowBuffer
from example_stream import EVENTS, EXPECTED_WINDOW
from simulator.generator import generate
from simulator.replay import replay


class SimulatorTest(unittest.TestCase):
    def test_o3_live_only_calls_the_stand_and_stops(self):
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.side_effect = [False, False, True]
        with patch("simulator.generator.socket.socket") as socket:
            generate("172.22.0.53", stop)
            sender = socket.return_value.__enter__.return_value
            sent = sender.sendto.call_args_list
            socket.return_value.__exit__.assert_called_once()

        self.assertEqual(stop.wait.call_args_list, [call(1.0)] * 3)
        self.assertEqual([args[1] for args, _ in sent], [("172.22.0.53", 53)] * 3)
        expected = (
            (b"\x07example\x04test\x00", 1),
            (b"\x03www\x07example\x04test\x00", 1),
            (b"\x06status\x07example\x04test\x00", 16),
        )
        for (args, _), (name, qtype) in zip(sent, expected, strict=True):
            packet = args[0]
            self.assertEqual(struct.unpack("!6H", packet[:12])[1:], (0x0100, 1, 0, 0, 0))
            self.assertEqual(packet[12:-4], name)
            self.assertEqual(struct.unpack("!2H", packet[-4:]), (qtype, 1))

    def test_mixed_and_manual_controls(self):
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.side_effect = [False, False, False, True]
        controls = Mock(side_effect=[("mixed", 2, False), ("mixed", 4, False),
                                    ("normal", 0, False), ("normal", 0, True)])
        with patch("simulator.generator.monotonic", side_effect=[0, 1, 11, 12]), \
                patch("simulator.generator.socket.socket") as socket:
            generate("172.30.53.53", stop, controls)
            sent = socket.return_value.__enter__.return_value.sendto.call_args_list
        self.assertEqual(stop.wait.call_args_list, [call(0.5), call(0.25), call(0.1), call(0.1)])
        self.assertEqual(len(sent), 3)
        self.assertEqual([struct.unpack("!H", c.args[0][-4:-2])[0] for c in sent], [1, 16, 1])
        self.assertTrue(all(c.args[1] == ("172.30.53.53", 53) for c in sent))

    def test_live_pre_stopped_does_not_open_socket(self):
        stop = Event()
        stop.set()
        with patch("simulator.generator.socket.socket") as socket:
            generate("172.22.0.53", stop)
            socket.assert_not_called()

    def test_live_failure_reaches_caller(self):
        with patch("simulator.generator.socket.socket") as socket:
            sender = socket.return_value.__enter__.return_value
            sender.sendto.side_effect = OSError("test send failure")
            with self.assertRaisesRegex(OSError, "test send failure"):
                generate("172.22.0.53", Event())
            socket.return_value.__exit__.assert_called_once()

    def test_o3_replay_timing_and_expected_windows(self):
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        elapsed = 0.0

        def wait(seconds):
            nonlocal elapsed
            elapsed += seconds
            return False

        stop.wait.side_effect = wait
        with patch("simulator.replay.monotonic", side_effect=lambda: elapsed):
            with patch("socket.socket") as socket:
                events = list(replay(stop))
                socket.assert_not_called()

        self.assertEqual(events[:4], list(EVENTS))
        self.assertEqual(events[-1], Tick(20.0))
        self.assertEqual(stop.wait.call_args_list, [call(s) for s in (1, 1, 1, 7, 1, 1, 1, 7)])
        buffer = WindowBuffer()
        windows = []
        for event in events:
            windows.extend(buffer.advance(event.elapsed))
            if isinstance(event, Query):
                buffer.add(event)
        self.assertEqual(len(windows), 2)
        self.assertEqual(windows[0], EXPECTED_WINDOW)
        self.assertEqual(windows[1].features, FeatureVector(3, 1.0, 10.0, 0.0))

    def test_o3_replay_can_stop_during_wait(self):
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.side_effect = [False, True]
        with patch("simulator.replay.monotonic", side_effect=[100.0, 100.25, 101.5]):
            self.assertEqual(list(replay(stop)), [EVENTS[0]])
        self.assertEqual(stop.wait.call_args_list, [call(0.75), call(0.5)])

    def test_replay_pre_stopped_does_not_open_fixture(self):
        stop = Event()
        stop.set()
        with patch.object(Path, "open") as opener:
            self.assertEqual(list(replay(stop)), [])
            opener.assert_not_called()

    def test_replay_reports_invalid_json_line(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "broken.jsonl"
            path.write_text('{"elapsed": 0}\n{"elapsed":\n', encoding="utf-8")

            with patch("simulator.replay._FIXTURE", path):
                with self.assertRaisesRegex(ValueError, r"^broken\.jsonl:2: ") as error:
                    list(replay(Event()))

        self.assertIsInstance(error.exception.__cause__, json.JSONDecodeError)

    def test_replay_reports_query_missing_required_field(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "incomplete.jsonl"
            path.write_text(
                '{"elapsed": 0}\n'
                '{"elapsed": 0, "client_ip": "192.0.2.10", '
                '"base_domain": "example.test", "subdomain": "aa"}\n',
                encoding="utf-8",
            )

            with patch("simulator.replay._FIXTURE", path):
                with self.assertRaisesRegex(
                    ValueError, r"^incomplete\.jsonl:2: Неверные поля Query"
                ):
                    list(replay(Event()))

    def test_replay_rejects_decreasing_time(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "demo.jsonl"
            path.write_text('{"elapsed": 1}\n{"elapsed": 0.5}\n', encoding="utf-8")
            stop = Mock(spec=Event)
            stop.is_set.return_value = False
            stop.wait.return_value = False
            with patch("simulator.replay._FIXTURE", path):
                with self.assertRaisesRegex(ValueError, "demo.jsonl:2"):
                    list(replay(stop))


if __name__ == "__main__":
    unittest.main()
