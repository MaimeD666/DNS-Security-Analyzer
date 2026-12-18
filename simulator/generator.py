import random
import secrets
import socket
import struct
from ipaddress import IPv4Address
from string import ascii_lowercase, digits
from threading import Event
from time import monotonic

from dns_analyzer.features import WINDOW_SECONDS


A, TXT = 1, 16
_SERVICES = ("www", "api", "mail", "cdn", "auth", "img", "docs", "git", "chat",
             "shop", "news", "login", "map", "blog", "files", "vpn", "mx", "ns")


def _host(rng, service, length):
    token = "".join(rng.choices(ascii_lowercase + digits, k=length))
    return rng.choice((token, f"{service}-{token}", f"{token}.{service}"))


def _ordinary(rng):
    hosts = [(name, A) for name in rng.sample(_SERVICES, 4)]
    hosts.append(("", A))
    hosts.append((rng.choice(("status", "_dmarc", "mail", "dns")), TXT))
    hosts.append((_host(rng, rng.choice(("cdn", "img")), rng.randint(6, 12)), A))
    while True:
        rng.shuffle(hosts)
        yield from hosts


def _suspicious(rng):
    while True:
        for service in rng.sample(_SERVICES, 7):
            name = _host(rng, service, rng.randint(10, 28))
            yield name, rng.choice((A, TXT, TXT))
        yield rng.choice(_SERVICES), A


def _question(name: str, qtype: int) -> bytes:
    header = struct.pack("!6H", secrets.randbits(16), 0x0100, 1, 0, 0, 0)
    labels = [label.encode("ascii") for label in name.split(".")]
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return header + qname + struct.pack("!2H", qtype, 1)


def generate(server: str, stop: Event, controls=None, elapsed=0.0) -> None:
    address = (str(IPv4Address(server)), 53)
    if stop.is_set():
        return

    rng = random.Random()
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
                ordinary = _ordinary(rng)
                samples = _suspicious(rng)
                random_sample = rng.choice((True, False))
                last_window = window
            sample = (scenario == "suspicious"
                      or scenario == "mixed" and window % 2 == 1
                      or scenario == "random" and random_sample)
            subdomain, qtype = next(samples if sample else ordinary)
            name = f"{subdomain}.example.test" if subdomain else "example.test"
            sender.sendto(_question(name, qtype), address)
            if stop.wait(1 / rate if rate else 0.1):
                break
