"""Учебные DNS-вопросы в локальной зоне CoreDNS."""

import secrets
import socket
import struct
from ipaddress import IPv4Address
from itertools import cycle
from threading import Event
from time import monotonic

from dns_analyzer.features import WINDOW_SECONDS


_QUESTIONS = (("example.test", 1), ("www.example.test", 1), ("status.example.test", 16))
# Заранее заданные имена стенда. Пользовательские данные в запросы не попадают.
_SAMPLES = tuple((f"demo-sample-{i:03d}.example.test", 16) for i in range(128))


def _question(name: str, qtype: int) -> bytes:
    header = struct.pack("!6H", secrets.randbits(16), 0x0100, 1, 0, 0, 0)
    labels = [label.encode("ascii") for label in name.split(".")]
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return header + qname + struct.pack("!2H", qtype, 1)


def generate(server: str, stop: Event, controls=None, elapsed=0.0) -> None:
    """Читать настройки перед каждым вопросом. Нулевая скорость — ручной режим."""
    address = (str(IPv4Address(server)), 53)
    if stop.is_set():
        return

    ordinary, samples = cycle(_QUESTIONS), cycle(_SAMPLES)
    started = monotonic() - elapsed
    last_window = None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.settimeout(1.0)
        while not stop.is_set():
            scenario, rate, single = controls() if controls else ("normal", 1, False)
            if rate == 0 and not single:
                stop.wait(0.1)
                continue
            window = int((monotonic() - started) // WINDOW_SECONDS)
            if window != last_window:
                random_sample = secrets.choice((True, False))
                last_window = window
            sample = (scenario == "suspicious"
                      or scenario == "mixed" and window % 2 == 1
                      or scenario == "random" and random_sample)
            name, qtype = next(samples if sample else ordinary)
            sender.sendto(_question(name, qtype), address)
            if stop.wait(1 / rate if rate else 0.1):
                break
