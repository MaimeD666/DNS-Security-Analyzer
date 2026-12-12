# Окружение команды

Базовая платформа для живой демонстрации — Linux x86-64 с Python 3.12. Стандартной библиотеки достаточно для типов данных и тестов с подставным потоком. Для рабочего захвата Степан использует Scapy, для выделения базового домена — tldextract со встроенным списком суффиксов. Версии этих двух библиотек закреплены в [requirements.txt](../requirements.txt).

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python scripts/check_environment.py
python main.py --help
```

Сейчас requirements.txt содержит Scapy и tldextract. До сборки Михаил дополнительно устанавливает `python -m pip install -r requirements-web.txt`, Кирилл — `python -m pip install -r requirements-model.txt` после добавления соответствующих файлов. Кирилл подключит оба списка в общий requirements.txt при сборке.

## Договорённости для Compose

- Сервисы `app` и `dns` в отдельной внутренней сети. CoreDNS отвечает за example.test без внешней пересылки. Адрес dns передаётся в app через DNS_SERVER, имя интерфейса через DNS_INTERFACE. Степан проверяет, что маршрут к серверу идёт через этот интерфейс.
- Сборка app из корня проекта через infrastructure/Dockerfile. Степан устанавливает зависимости из requirements.txt, libpcap и даёт минимально необходимые права захвата. Параметры tldextract — `suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True`.
- Целевая команда контейнера — `python -m uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1`. Публикация порта на хосте только `127.0.0.1:8000:8000`. DNS-порт на хост не публикуется. Внешние ресурсы странице не нужны.
- Для финальной проверки подготовить модель по models/README.md, запустить `docker compose up --build`, открыть http://127.0.0.1:8000 и пройти С3. Для остановки стенда — `docker compose down`. Эти команды станут доступны после интеграции.

[Установка Scapy](https://scapy.readthedocs.io/en/stable/installation.html) · [Настройки tldextract](https://pypi.org/project/tldextract/5.3.0/)
