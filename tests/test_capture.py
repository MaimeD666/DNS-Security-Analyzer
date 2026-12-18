from unittest import TestCase

from scapy.all import DNS, DNSQR, IP, UDP, TCP

from dns_analyzer.contracts import Query
from dns_analyzer.parser import capture, parse_packet


class CaptureTests(TestCase):
    def test_dns_capture(self):
        ip = IP(src="192.0.2.10", dst="192.0.2.53")
        udp = UDP(sport=53000, dport=53)
        question = DNSQR(qname="A.B.Example.CO.UK.")
        for packet in (
            ip / udp / DNS(qr=1, qd=question),
            ip / TCP(dport=53) / DNS(qd=question),
            IP(flags="MF") / udp / DNS(qd=question),
            ip / udp / DNS(qd=DNSQR(qname="bad!.example.test")),
        ):
            self.assertIsNone(parse_packet(packet, 1.0))

        for kind in (1, 16):
            question.qtype = kind
            packet = IP(bytes(ip / udp / DNS(qd=question)))
            expected = Query(1.0, "192.0.2.10", "example.co.uk", "a.b", kind)
            self.assertEqual(parse_packet(packet, 1.0), expected)

        with self.assertRaises(OSError):
            next(capture("dns-no-such0"))
