"""Пассивный источник DNS-событий по docs/contract.md."""

from collections.abc import Iterator
from math import isfinite

from scapy.all import DNS, DNSQR, IP, UDP, IPv6, Packet

from .contracts import Query, Tick
from .domains import split_domain


def _first_question(dns: DNS) -> DNSQR:
    """Проверить заголовок DNS и получить первый вопрос.

    Args:
        dns: Слой DNS из принятого UDP-пакета.

    Returns:
        Первый вопрос с именем в байтах и числовым типом.

    Raises:
        ValueError: Получен ответ либо повреждён заголовок или вопрос.
    """
    if dns.qr != 0:
        raise ValueError("Получен ответ DNS")
    questions = dns.qd
    if not questions:
        raise ValueError("Отсутствуют вопросы DNS")
    count = dns.qdcount
    if count is not None and count != len(questions):
        raise ValueError("Число вопросов DNS не совпадает с заголовком")
    question = questions[0]
    if not isinstance(question, DNSQR):
        raise ValueError("Повреждён первый вопрос DNS")
    return question


def parse_packet(packet: Packet | None, elapsed: float) -> Query | None:
    """Преобразовать поддерживаемый DNS-запрос в событие.

    Args:
        packet: Принятый пакет Scapy или None при отсутствии данных.
        elapsed: Секунды по монотонным часам от начала захвата.

    Returns:
        Query с первым вопросом. Для неподходящих или повреждённых
        пакетов и некорректного времени возвращается None.
    """
    if not isinstance(packet, Packet):
        return None
    if not isinstance(elapsed, (int, float)):
        return None
    try:
        if not isfinite(elapsed) or elapsed < 0:
            return None
        if IP not in packet or IPv6 in packet:
            return None
        ip = packet[IP]
        if ip.version != 4 or ip.proto != 17:
            return None
        header_length = ip.ihl
        if header_length is not None and not 5 <= header_length <= 15:
            return None
        if ip.frag != 0 or ip.flags.MF:
            return None

        udp = ip.payload
        if not isinstance(udp, UDP) or udp.dport != 53:
            return None
        dns = udp.payload
        if not isinstance(dns, DNS):
            return None

        question = _first_question(dns)
        name = question.qname.decode("ascii")
        base_domain, subdomain = split_domain(name)
        return Query(
            elapsed, ip.src, base_domain, subdomain, question.qtype
        )
    except (ValueError, OverflowError):
        return None


def capture(interface: str) -> Iterator[Query | Tick]:
    """Источник освобождает интерфейс при закрытии генератора."""
    raise NotImplementedError("Блок захвата ещё в разработке")
