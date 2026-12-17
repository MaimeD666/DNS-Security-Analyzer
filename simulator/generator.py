"""Обычные DNS-вопросы в локальной зоне CoreDNS."""

import secrets
import socket
import struct
from ipaddress import IPv4Address
from itertools import cycle
from threading import Event


_QUESTIONS = (("example.test", 1), ("www.example.test", 1), ("status.example.test", 16))
_INTERVAL = 1.0


def _question(name: str, qtype: int) -> bytes:
    header = struct.pack("!6H", secrets.randbits(16), 0x0100, 1, 0, 0, 0)
    labels = [label.encode("ascii") for label in name.split(".")]
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return header + qname + struct.pack("!2H", qtype, 1)


def generate(server: str, stop: Event) -> None:
    """Раз в секунду отправлять вопрос на IPv4-адрес учебного CoreDNS."""
    address = (str(IPv4Address(server)), 53)
    if stop.is_set():
        return

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.settimeout(_INTERVAL)
        for name, qtype in cycle(_QUESTIONS):
            if stop.is_set():
                break
            sender.sendto(_question(name, qtype), address)
            if stop.wait(_INTERVAL):
                break
