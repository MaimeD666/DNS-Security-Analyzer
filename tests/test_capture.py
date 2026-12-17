"""Проверки доменных имён и разбора DNS без сетевого захвата."""

import unittest
from unittest.mock import Mock, call, patch

from scapy.all import DNS, DNSQR, IP, UDP, IPv6, Raw, TCP
from scapy.error import Scapy_Exception
from scapy.supersocket import SuperSocket

from dns_analyzer.contracts import Query, Tick
from dns_analyzer.domains import normalize_domain, split_domain
from dns_analyzer.parser import capture, parse_packet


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
        """Отклонить пустые метки, неверные символы и лишнюю длину."""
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
        """Сохранить поля Query для A и TXT до и после кодирования."""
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
        """Пропустить другие протоколы, порты и фрагменты IPv4."""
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
        """Взять первый вопрос и отклонить неверный счётчик."""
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
        """Принять ноль, отклонить отрицательное и неконечное время."""
        packet = _query_packet()
        self.assertEqual(
            parse_packet(packet, 0.0),
            Query(0.0, "192.0.2.10", "example.co.uk", "a.b", 1),
        )
        for elapsed in (-1.0, float("nan"), float("inf")):
            with self.subTest(elapsed=elapsed):
                self.assertIsNone(parse_packet(packet, elapsed))


class CaptureTests(unittest.TestCase):
    """Захват с подставным сокетом и управляемыми монотонными часами."""

    def setUp(self):
        """Подменить открытие сокета и часы без доступа к интерфейсу."""
        self.socket = Mock(spec=SuperSocket)
        self.socket.select.return_value = []
        self.open_socket = self.enterContext(
            patch(
                "dns_analyzer.parser.conf.L2listen", return_value=self.socket
            )
        )
        self.clock = self.enterContext(patch("dns_analyzer.parser.monotonic"))
        self.stream = capture("dns-test0")
        self.addCleanup(self.stream.close)

    def test_ticks_in_silence(self):
        """Выдать Tick в тишине и закрыть сокет один раз."""
        self.clock.side_effect = [100.0, 100.0, 101.0, 101.0, 102.0]
        self.assertEqual(
            [next(self.stream), next(self.stream)], [Tick(1.0), Tick(2.0)]
        )
        self.open_socket.assert_called_once_with(iface="dns-test0")
        self.assertEqual(self.socket.select.call_args_list, [
            call([self.socket], 1.0), call([self.socket], 1.0),
        ])
        self.socket.recv.assert_not_called()
        self.socket.close.assert_not_called()
        self.stream.close()
        self.stream.close()
        self.socket.close.assert_called_once_with()

    def test_query_tick_order(self):
        """Чередовать Query и Tick с неубывающим временем от старта."""
        self.clock.side_effect = [
            100.0, 100.0, 100.25, 101.0, 101.0, 101.5, 102.0,
        ]
        self.socket.select.return_value = [self.socket]
        self.socket.recv.side_effect = [
            _query_packet(qtype=1), _query_packet(qtype=16),
        ]
        events = [next(self.stream) for _ in range(4)]
        self.assertEqual(events, [
            Query(0.25, "192.0.2.10", "example.co.uk", "a.b", 1),
            Tick(1.0),
            Query(1.5, "192.0.2.10", "example.co.uk", "a.b", 16),
            Tick(2.0),
        ])
        times = [event.elapsed for event in events]
        self.assertEqual(times, sorted(times))
        self.socket.close.assert_not_called()
        self.stream.close()
        self.socket.close.assert_called_once_with()

    def test_unsupported_packets_do_not_delay_tick(self):
        """Пропускать посторонние пакеты без задержки Tick."""
        self.clock.side_effect = [
            100.0, 100.0, 100.25, 100.5, 100.75, 101.0,
        ]
        self.socket.select.return_value = [self.socket]
        response = _query_packet()
        response[DNS].qr = 1
        self.socket.recv.side_effect = [IP() / TCP(dport=53), response]
        self.assertEqual(next(self.stream), Tick(1.0))
        self.assertEqual(self.socket.select.call_args_list, [
            call([self.socket], 1.0), call([self.socket], 0.5),
        ])

    def test_empty_read_keeps_ticking(self):
        """Продолжить отсчёт, если готовый сокет не вернул пакет."""
        self.clock.side_effect = [100.0, 100.0, 101.0]
        self.socket.select.return_value = [self.socket]
        self.socket.recv.return_value = None
        self.assertEqual(next(self.stream), Tick(1.0))
        self.socket.recv.assert_called_once_with()

    def test_open_error(self):
        """Передать OSError с именем интерфейса и исходной причиной."""
        errors = (
            ValueError("Unknown interface"),
            PermissionError("Operation not permitted"),
            Scapy_Exception("Capture unavailable"),
        )
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.open_socket.side_effect = error
                stream = capture("missing0")
                self.addCleanup(stream.close)
                with self.assertRaisesRegex(OSError, "missing0") as raised:
                    next(stream)
                self.assertIs(raised.exception.__cause__, error)
        self.clock.assert_not_called()
        self.socket.close.assert_not_called()

    def test_invalid_interface(self):
        """Отклонить пустое имя интерфейса и нулевой байт."""
        for interface in ("", "  ", "dns\x00test"):
            with self.subTest(interface=interface):
                stream = capture(interface)
                self.addCleanup(stream.close)
                with self.assertRaises(OSError):
                    next(stream)
        self.open_socket.assert_not_called()

    def test_socket_errors_close_source(self):
        """Закрыть источник при ошибке ожидания или чтения пакета."""
        for operation in ("select", "recv"):
            for error_type in (OSError, Scapy_Exception):
                with self.subTest(operation=operation, error=error_type):
                    socket = Mock(spec=SuperSocket)
                    socket.select.return_value = [socket]
                    error = error_type("socket failed")
                    getattr(socket, operation).side_effect = error
                    self.open_socket.return_value = socket
                    self.clock.side_effect = [100.0, 100.0]
                    stream = capture("dns-test0")
                    self.addCleanup(stream.close)
                    with self.assertRaisesRegex(
                        OSError, "Ошибка захвата пакета"
                    ) as raised:
                        next(stream)
                    self.assertIs(raised.exception.__cause__, error)
                    socket.close.assert_called_once_with()
                    stream.close()
                    socket.close.assert_called_once_with()

    def test_keyboard_interrupt_closes_source(self):
        """Освободить сокет и передать KeyboardInterrupt."""
        self.clock.side_effect = [100.0, 100.0]
        self.socket.select.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            next(self.stream)
        self.socket.close.assert_called_once_with()

    def test_close_before_first_read(self):
        """Закрыть ещё не запущенный поток без открытия интерфейса."""
        self.stream.close()
        self.open_socket.assert_not_called()
        self.socket.close.assert_not_called()
