from contextlib import nullcontext
from itertools import islice
from random import Random
from threading import Event
from unittest import TestCase
from unittest.mock import Mock, patch

from scapy.all import DNS

from simulator.generator import _ordinary, _suspicious, generate
from simulator.replay import replay


class SimulatorTests(TestCase):
    def test_traffic_generator(self):
        for profile in (_ordinary, _suspicious):
            questions = list(islice(profile(Random(42)), 30))
            names = {name for name, kind in questions}
            self.assertEqual({kind for name, kind in questions}, {1, 16})
            if profile is _ordinary:
                self.assertTrue(3 < len(names) < 15)
            else:
                self.assertGreater(len(names), 25)
                self.assertGreater(len(set(map(len, names))), 5)

        controls = iter([("normal", 2, False), ("random", 4, False),
                         ("normal", 0, False), ("suspicious", 0, True)])
        sender = Mock()
        stop = Event()
        with patch("simulator.generator.socket.socket", return_value=nullcontext(sender)), \
                patch.object(stop, "wait", side_effect=[False, False, False, True]) as wait:
            generate("172.30.53.53", stop, lambda: next(controls))
        self.assertEqual([c.args[0] for c in wait.call_args_list], [0.5, 0.25, 0.1, 0.1])
        self.assertEqual(sender.sendto.call_count, 3)
        for call in sender.sendto.call_args_list:
            packet, address = call.args
            self.assertEqual(address, ("172.30.53.53", 53))
            question = DNS(packet).qd[0]
            self.assertIn(question.qtype, (1, 16))
            self.assertEqual(question.qname.split(b".")[-3:], [b"example", b"test", b""])

        with patch("simulator.replay.monotonic", side_effect=[0, 1]), patch("socket.socket") as socket:
            stream = replay(stop)
            next(stream)
            stop.set()
            self.assertEqual(list(stream), [])
            socket.assert_not_called()
