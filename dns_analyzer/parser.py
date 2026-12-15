"""Пассивный источник DNS-событий по docs/contract.md."""

from collections.abc import Iterator
from math import isfinite
from time import monotonic

from scapy.all import DNS, DNSQR, IP, UDP, IPv6, Packet, conf
from scapy.error import Scapy_Exception
from scapy.supersocket import SuperSocket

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


def _receive_packet(socket: SuperSocket, timeout: float) -> Packet | None:
    """Дождаться пакета с ограничением времени ожидания.

    Args:
        socket: Открытый сокет захвата Scapy.
        timeout: Максимальное время ожидания в секундах.

    Returns:
        Принятый пакет или None, если данных пока нет.

    Raises:
        OSError: Ожидание или чтение завершилось ошибкой захвата.
    """
    try:
        ready = socket.select([socket], timeout)
        if not ready:
            return None
        return socket.recv()
    except (OSError, Scapy_Exception) as error:
        raise OSError(f"Ошибка захвата пакета: {error}") from error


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
    """Читать события до остановки и освободить сокет при закрытии.

    Открытие интерфейса выполняется при первом чтении генератора.

    Args:
        interface: Имя сетевого интерфейса без нормализации или подмены.

    Yields:
        Query для принятого вопроса или Tick по секундному таймеру.
        Время событий отсчитывается от старта монотонными часами.

    Raises:
        OSError: Некорректное имя интерфейса или ошибка захвата.
        KeyboardInterrupt: Пользователь прервал ожидание или чтение.
    """
    if not isinstance(interface, str) or not interface.strip():
        raise OSError("Необходимо непустое имя сетевого интерфейса")
    if "\x00" in interface:
        raise OSError("Имя интерфейса содержит нулевой байт")
    try:
        capture_socket = conf.L2listen(iface=interface)
    except (OSError, ValueError, RuntimeError, Scapy_Exception) as error:
        raise OSError(
            f"Не удалось открыть интерфейс {interface!r}: {error}"
        ) from error

    try:
        started = monotonic()
        next_tick = started + 1.0
        while True:
            now = monotonic()
            if now >= next_tick:
                next_tick = now + 1.0
                yield Tick(now - started)
                continue

            packet = _receive_packet(capture_socket, next_tick - now)
            if packet is None:
                continue
            query = parse_packet(packet, monotonic() - started)
            if query is not None:
                yield query
    finally:
        capture_socket.close()
