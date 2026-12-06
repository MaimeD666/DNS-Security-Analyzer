# Окружение команды

Базовая платформа для живой демонстрации — Linux x86-64 с Python 3.12. Стандартной библиотеки достаточно для интерфейсов, справки CLI и тестов с подставным потоком. Для рабочего захвата Степан использует Scapy, для выделения базового домена — tldextract со встроенным списком суффиксов. Версии этих двух библиотек закреплены в [requirements.txt](../requirements.txt).

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python scripts/check_environment.py
python main.py --help
```

На Windows окружение создаётся командой `py -3.12 -m venv .venv` и активируется через `.venv\Scripts\Activate.ps1`. Проверка окружения разбирает DNS-вопрос в памяти и проверяет работу со встроенным списком суффиксов. Доступ к интерфейсу команда отдельно проверит на Linux по З2 и С3.

Для демонстрации выбрать интерфейс по выводу `ip -brief address` и дать процессу права на захват на учебном стенде. Если для фильтра Scapy используется BPF, на Linux понадобится libpcap. Параметры tldextract — `suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True`. [Установка Scapy](https://scapy.readthedocs.io/en/stable/installation.html) · [Настройки tldextract](https://pypi.org/project/tldextract/5.3.0/)

Зависимости выбранной нейросети и инструкцию по её подготовке добавляет Кирилл в PR модели. Для проверки остальных модулей достаточно объектов из общего контракта.
