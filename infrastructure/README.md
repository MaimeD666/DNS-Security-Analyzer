# Стенд DNS-захвата

Стенд проверяет блок Степана (З1-З2) в отдельной сети Compose.
CoreDNS отвечает на A и TXT для `example.test` и любых ее поддоменов.
Внешней пересылки DNS нет. Трафик хоста и чужих контейнеров не захватывается.

## Состав и версии

- `app`: Python 3.12.16 slim-bookworm, Scapy 2.6.1, tldextract 5.3.0,
  libpcap 1.10.3-1 из Debian Bookworm при проверенной сборке.
  Базовый образ закреплен тегом и SHA256.
- `dns`: CoreDNS 1.15.0, также закреплен тегом и SHA256 в `compose.yaml`.
- При подготовке на хосте: Docker Engine 26.1.5, Compose 2.26.1.
- Сеть `dns_lab`: внутренняя bridge-сеть `172.30.53.0/24`.
- `app`: `172.30.53.10`, `DNS_INTERFACE=eth0`.
- `dns`: `172.30.53.53`, `DNS_SERVER=172.30.53.53`, UDP/TCP 53 внутри сети.

Эти интерфейс и адрес сервера предназначены для Ильи и Кирилла.
Перед захватом команда ниже проверяет маршрут к серверу.
Если подсеть пересекается с существующей сетью, согласуйте другой диапазон
и одновременно исправьте IPAM, оба адреса, DNS_SERVER и ожидания проверки.

Контейнеры не используют privileged или сеть хоста. Все capabilities
сняты; `app` получает только NET_RAW, `dns` - NET_BIND_SERVICE.
Файловые системы доступны только для чтения, у `app` есть временный `/tmp`.
Corefile подключен только для чтения. Порт DNS не опубликован на хосте.
Порт будущей панели задан только как `127.0.0.1:8000:8000`.

`.dockerignore` исключает Git, виртуальное окружение, кеши, файлы .env
и дампы трафика из контекста сборки.

## Подготовка и тесты

Команды выполняются из корня репозитория. Пользователю вне группы docker
нужен `sudo`; пароль вводится только в запросе sudo своего терминала.

```bash
sudo docker compose config -q
sudo docker compose build app
sudo docker compose pull dns
sudo docker compose up -d dns
sudo docker compose run --rm -T --no-deps app python -m unittest discover -s tests -v
```

Сеть изолирована во время работы. Доступ к Debian, PyPI и Docker Hub
нужен при сборке и загрузке образов. Фиксация образов не фиксирует
транзитивные пакеты pip и apt.

Общая интеграция пока отсутствует: текущий `main.py` не создает FastAPI app,
а requirements.txt еще не включает зависимости панели и модели.
Поэтому `docker compose up` целиком до интеграции не используется.
Целевая команда uvicorn уже задана по docs/stack.md; для проверки блока
переопределяем ее временной командой Python, без фиктивного приложения.

## A, TXT, Query, Tick и закрытие захвата

A-запрос возвращает `192.0.2.123`, TXT - `dns-security-analyzer`.
Следующая команда сначала дожидается Tick, затем отправляет два вопроса
из того же контейнера и проверяет ответы и реальные Query. После них
ожидаются еще два Tick в тишине. Проверяются порядок времени, ошибка
неизвестного интерфейса и закрытый файловый дескриптор после close().
Поток нужен только для отправки вопросов, пока основной поток читает захват.
Все имена и адреса в проверке относятся к искусственному стенду.

```bash
sudo docker compose run --rm -T --no-deps app python - <<'PY'
import json
import os
import socket
import sys
from dataclasses import asdict
from threading import Thread
from time import monotonic

from scapy.all import DNS, DNSQR, conf

from dns_analyzer.contracts import Query, Tick
from dns_analyzer.parser import capture


def send_queries():
    """Send A and TXT only to the configured lab server."""
    try:
        for name, qtype, expected in (
            ("A.Example.TEST.", 1, "192.0.2.123"),
            ("B.Example.TEST.", 16, "dns-security-analyzer"),
        ):
            request = DNS(id=100 + qtype, qd=DNSQR(qname=name, qtype=qtype))
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(3)
                client.connect((server, 53))
                assert client.getsockname()[0] == client_ip
                client.send(bytes(request))
                response = DNS(client.recv(4096))
            assert response.id == request.id and response.qr == 1
            assert response.rcode == 0 and len(response.an) == 1
            answer = response.an[0]
            assert answer.type == qtype
            value = answer.rdata
            if qtype == 16:
                value = b"".join(value).decode("ascii")
            assert value == expected, value
            responses.append({"name": name, "qtype": qtype, "answer": value})
    except Exception as error:
        errors.append(repr(error))


assert sys.version_info[:2] == (3, 12), sys.version
server = os.environ["DNS_SERVER"]
interface = os.environ["DNS_INTERFACE"]
route_interface, client_ip, gateway = conf.route.route(server)
assert route_interface == interface, (route_interface, interface)
assert client_ip == "172.30.53.10", client_ip
responses = []
errors = []
stream = capture(interface)
try:
    events = [next(stream)]
    assert isinstance(events[0], Tick)
    capture_socket = stream.gi_frame.f_locals["capture_socket"]
    assert not capture_socket.closed
    sender = Thread(target=send_queries)
    sender.start()
    deadline = monotonic() + 10
    while monotonic() < deadline:
        event = next(stream)
        events.append(event)
        if isinstance(event, Tick) and event.elapsed >= 3:
            break
    sender.join(timeout=5)
    assert not sender.is_alive()
finally:
    stream.close()

assert capture_socket.closed and capture_socket.ins.fileno() == -1
assert stream.gi_frame is None
assert not errors, errors
assert len(responses) == 2, responses
queries = [event for event in events if isinstance(event, Query)]
ticks = [event for event in events if isinstance(event, Tick)]
assert len(queries) == 2, queries
assert [(q.client_ip, q.base_domain, q.subdomain, q.qtype) for q in queries] == [
    (client_ip, "example.test", "a", 1),
    (client_ip, "example.test", "b", 16),
]
times = [event.elapsed for event in events]
assert times == sorted(times), times
assert len(ticks) >= 3, ticks
assert sum(t.elapsed > queries[-1].elapsed for t in ticks) >= 2
invalid = capture("dns-no-such0")
try:
    next(invalid)
except OSError as error:
    interface_error = str(error)
    assert "dns-no-such0" in interface_error
else:
    raise AssertionError("Unknown interface was accepted")
finally:
    invalid.close()

print(json.dumps({
    "python": sys.version.split()[0],
    "route": [route_interface, client_ip, gateway],
    "responses": responses,
    "events": [{"type": type(e).__name__, **asdict(e)} for e in events],
    "unknown_interface": interface_error,
    "socket_closed": capture_socket.closed,
    "socket_fd": capture_socket.ins.fileno(),
}, ensure_ascii=False, indent=2))
print("DNS_STAGE3_PROBE_OK")
PY
```

Успех обозначается строкой `DNS_STAGE3_PROBE_OK`. Блок JSON перед ней
содержит фактические ответы A/TXT, маршрут, события и состояние сокета.
При ошибке не считать проверку пройденной: сохранить вывод и исправить причину.

## Остановка

```bash
sudo docker compose logs --no-color dns
sudo docker compose down
```

Последняя команда останавливает только этот проект. Глобальная очистка,
удаление чужих контейнеров, образов и томов не нужны.

## Фактические результаты

Проверка выполнена 16.12.2026. Docker-команды запущены пользователем
в терминале с ручным вводом пароля sudo; журнал проверен после выполнения.
Начало запуска: 21:32:33 МСК. Все проверки ниже фактически завершились.

| Проверка | Результат |
| --- | --- |
| `sudo docker compose config -q` | Код 0 |
| `sudo docker compose build app` | Успех, Python 3.12.16 |
| Загрузка и запуск `dns` | Успех, CoreDNS 1.15.0, linux/amd64 |
| A для `A.Example.TEST.` | NOERROR, `192.0.2.123` |
| TXT для `B.Example.TEST.` | NOERROR, `dns-security-analyzer` |
| Маршрут к `172.30.53.53` | `eth0`, источник `172.30.53.10`, шлюз `0.0.0.0` |
| Реальный захват | Два Query с типами 1 и 16; ответы не учтены как запросы |
| Тишина | Один Tick до запросов, еще два после них |
| Порядок событий | Время не убывает |
| Неизвестный интерфейс `dns-no-such0` | OSError с именем интерфейса |
| `stream.close()` | Сокет закрыт, `fileno() == -1`, генератор завершен |
| unittest в контейнере Python 3.12.16 | 18 тестов, OK |
| pytest на хосте Python 3.13.5 | 18 тестов и 44 подслучая прошли |
| unittest на хосте | 18 тестов, OK |
| `git diff --check` | Без ошибок |
| `sudo docker compose down` | Контейнер dns и сеть проекта удалены |

Полученная последовательность (время округлено до шести знаков):

```text
Tick(1.000457)
Query(1.003261, "172.30.53.10", "example.test", "a", 1)
Query(1.091204, "172.30.53.10", "example.test", "b", 16)
Tick(2.001403)
Tick(3.002472)
```

З1 пройдена автоматическими тестами: A/TXT, ответ, фрагменты,
неверные имена и составной суффикс co.uk. З2 пройдена на реальном
стенде: Query, Tick в тишине, неизвестный интерфейс и закрытие сокета.
Диагностика закончилась маркером `DNS_STAGE3_PROBE_OK`.
Ошибок в parser.py или domains.py при реальном захвате не обнаружено;
их код и существующие тесты не изменялись. В реализации осталось
114 содержательных строк Python без тестов, документации и комментариев.

## Что остается для общей интеграции

Кирилл подключает в requirements.txt списки зависимостей панели и модели,
создает `main:app` и контроллер, подготавливает веса и соединяет генератор
с захватом. Затем команда проверяет полный запуск uvicorn, Start/Stop,
LIVE/REPLAY и приемку С1-С3. Этот стенд не подтверждает качество модели
или работу веб-панели. Зашифрованный DNS, TCP-захват и IPv6 вне объема ТЗ.
