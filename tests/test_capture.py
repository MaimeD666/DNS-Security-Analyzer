"""Проверки доменных имён и разбора DNS без сетевого захвата."""

import unittest

from scapy.all import DNS, DNSQR, IP, UDP, IPv6, Raw, TCP

from dns_analyzer.contracts import Query
from dns_analyzer.domains import normalize_domain, split_domain
from dns_analyzer.parser import parse_packet


def _query_packet(name: bytes = b"A.B.Example.CO.UK.", qtype: int = 1) -> IP:
    """Создать DNS-запрос с различимыми адресами клиента и сервера.

    Args:
        name: Имя первого вопроса в байтах.
        qtype: Числовой код типа вопроса.

    Returns:
        Пакет IPv4/UDP с одним вопросом DNS на порт 53.
    """
    return (
        IP(src="192.0.2.10", dst="192.0.2.53")
        / UDP(sport=53000, dport=53)
        / DNS(qd=DNSQR(qname=name, qtype=qtype))
    )


class DomainTests(unittest.TestCase):
    """Правила нормализации и выделения базового домена."""

    def test_normalize_domain(self):
        """Принять регистр, завершающую точку и граничные длины."""
        longest_name = ".".join(["a" * 63] * 3 + ["b" * 61])
        cases = (
            ("EXAMPLE.TEST", "example.test"),
            ("example.test.", "example.test"),
            ("_Service.-ABC.TEST.", "_service.-abc.test"),
            (longest_name + ".", longest_name),
        )
        for name, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(normalize_domain(name), expected)

    def test_invalid_domain(self):
        """Отклонить пустые метки, запрещённые символы и лишнюю длину."""
        too_long_name = ".".join(["a" * 63] * 3 + ["b" * 62])
        names = (
            "", "a..test", "example.test..", "bad name.test",
            "пример.test", "a" * 64 + ".test", too_long_name,
        )
        for name in names:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    normalize_domain(name)
                with self.assertRaises(ValueError):
                    split_domain(name)

    def test_split_domain(self):
        """Учесть составные и частные суффиксы и неизвестную зону."""
        cases = (
            ("A.B.Example.CO.UK.", ("example.co.uk", "a.b")),
            ("a.b.example.test", ("example.test", "a.b")),
            ("localhost", ("localhost", "")),
            ("co.uk", ("co.uk", "")),
            ("a.tenant.blogspot.com", ("tenant.blogspot.com", "a")),
        )
        for name, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(split_domain(name), expected)


class PacketTests(unittest.TestCase):
    """Отбор пакетов и преобразование первого вопроса в Query."""

    def test_parse_query(self):
        """Сохранить все поля Query для A и TXT до и после кодирования."""
        for qtype in (1, 16):
            packet = _query_packet(qtype=qtype)
            expected = Query(1.25, "192.0.2.10", "example.co.uk", "a.b", qtype)
            for decoded, candidate in (
                (False, packet), (True, IP(bytes(packet))),
            ):
                with self.subTest(qtype=qtype, decoded=decoded):
                    self.assertEqual(parse_packet(candidate, 1.25), expected)

    def test_skip_response(self):
        """Отбросить ответ по qr, даже если порт назначения равен 53."""
        packet = _query_packet()
        packet[DNS].qr = 1
        self.assertIsNone(parse_packet(packet, 1.25))

    def test_skip_unsupported_packet(self):
        """Отбросить другие протоколы, порты, фрагменты и отсутствие DNS."""
        packets = {
            "tcp": IP() / TCP(dport=53) / DNS(),
            "ipv6": IPv6() / UDP(dport=53) / DNS(),
            "other_port": IP() / UDP(dport=5353) / DNS(),
            "no_dns": IP() / UDP(dport=53) / Raw(load=b"not dns"),
            "first_fragment": IP(flags="MF") / UDP(dport=53) / DNS(),
            "later_fragment": IP(frag=1) / UDP(dport=53) / DNS(),
            "no_packet": None,
        }
        for case, packet in packets.items():
            with self.subTest(case=case):
                self.assertIsNone(parse_packet(packet, 1.25))

    def test_skip_invalid_question(self):
        """Пропустить негодный вопрос и успешно разобрать следующий."""
        empty_question = _query_packet()
        empty_question[DNS].qd = []
        empty_question[DNS].qdcount = 0
        damaged_question = _query_packet()
        damaged_question[DNS].qd = [Raw(load=b"bad")]
        packets = (
            _query_packet(name=b"a..test."),
            _query_packet(name=b"\xff.test."),
            empty_question,
            damaged_question,
        )
        for index, packet in enumerate(packets):
            with self.subTest(index=index):
                self.assertIsNone(parse_packet(packet, 1.25))
                self.assertEqual(
                    parse_packet(_query_packet(), 1.25),
                    Query(1.25, "192.0.2.10", "example.co.uk", "a.b", 1),
                )

    def test_first_question(self):
        """Взять первый из двух вопросов и отклонить неверный счётчик."""
        packet = _query_packet()
        packet[DNS].qd = [
            DNSQR(qname="first.example.test", qtype=16),
            DNSQR(qname="second.other.test", qtype=1),
        ]
        decoded = IP(bytes(packet))
        self.assertEqual(
            parse_packet(decoded, 1.25),
            Query(1.25, "192.0.2.10", "example.test", "first", 16),
        )
        decoded[DNS].qdcount = 3
        self.assertIsNone(parse_packet(decoded, 1.25))

    def test_elapsed_boundaries(self):
        """Принять нулевое время и отклонить отрицательное и неконечное."""
        packet = _query_packet()
        self.assertEqual(
            parse_packet(packet, 0.0),
            Query(0.0, "192.0.2.10", "example.co.uk", "a.b", 1),
        )
        for elapsed in (-1.0, float("nan"), float("inf")):
            with self.subTest(elapsed=elapsed):
                self.assertIsNone(parse_packet(packet, elapsed))
