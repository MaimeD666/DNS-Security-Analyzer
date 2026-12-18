# Проверка общей сборки

## Подготовка

Из чистой копии ветки сборки запустите команды из корня проекта. Для первой сборки нужен доступ к Docker Hub, Debian и PyPI.

```bash
docker compose config -q
docker compose up --build -d
docker compose logs app
docker compose exec -T app python scripts/check_environment.py
docker compose exec -T app sha256sum models/mlp.json
docker compose exec -T app python tests/check_stand.py
docker compose down
```

Дождитесь сообщения Uvicorn о запуске перед проверкой HTTP. Сверьте SHA-256 с [отчётом М2](../models/results.md). Установка использует готовые веса V2. Повторять обучение и загружать записи для демонстрации не требуется.

## Автоматические проверки

[Общий запуск](../tests/check_stand.py) включает шесть проверок компонентов и два сеанса на работающем стенде. [Тест API](../tests/test_api.py) проверяет обработку сбоя загрузки модели, повторный запуск и порог на значениях 0,499 и 0,5.

[Интеграционные тесты](../tests/test_integration.py) проверяют два окна смешанного LIVE и полную запись REPLAY, включая запросы каждого окна. В обоих случаях ожидаются решения OK и ALERT в хронологическом порядке. В панели новое окно отображается сверху. [Оценка на контрольных выборках](../models/results.md) выполняется отдельно.

### Контрольный запуск 17 декабря 2026 года

Docker Desktop, Linux arm64, Python 3.12.16, Scapy 2.6.1, tldextract 5.3.0. Контрольная сумма весов совпала с М2. Страница доступна через 127.0.0.1:8000. Маршрут к CoreDNS шёл через eth0 без шлюза.

| Источник | Клиент | Домен | Период, с | Запросы в окне | Оценка V2 | Решение |
| --- | --- | --- | --- | ---: | ---: | --- |
| LIVE | 172.30.53.10 | example.test | 0–10 | 9 | 2,43 × 10⁻⁹⁶ | OK |
| REPLAY | 192.0.2.10 | example.test | 0–10 | 3 | 2,55 × 10⁻⁶⁸ | OK |
| REPLAY | 192.0.2.10 | example.test | 10–20 | 3 | 0,99348 | ALERT |

В LIVE к моменту Stop принято 10 запросов. Десятый запрос попал в следующее окно, которое при остановке отброшено. Количество пакетов в LIVE зависит от времени запуска и остановки. REPLAY автоматически остановился после 6 запросов, 2 окон и 1 тревоги. Оба снимка сохранились после Stop. Проверка выполнялась через HTTP. Для приёмки на Linux x86-64 нужно повторить запуск и проверить отображение в браузере.

## История работы

| Блок | 14 декабря | 15 декабря | 16 декабря | PR и слияние |
| --- | --- | --- | --- | --- |
| Степан, захват | d02ebb8 | 3d58ea2 | ed66347 | [#10](https://github.com/MaimeD666/DNS-Security-Analyzer/pull/10) · ab35b65 |
| Илья, окна и источники | 3bdf49f, d8df10e | 5148c57 | 64522ed | [#8](https://github.com/MaimeD666/DNS-Security-Analyzer/pull/8) · 0e9a4e8 |
| Михаил, панель | c220c4f | dd0fe95 | 18292c4 | [#11](https://github.com/MaimeD666/DNS-Security-Analyzer/pull/11) · 051facd |
| Кирилл, план и модель | e870df8 | 8338e33 | 4498d02 | [#7](https://github.com/MaimeD666/DNS-Security-Analyzer/pull/7) · 2148dac |

Коммит e870df8 входит в [план команды](https://github.com/MaimeD666/DNS-Security-Analyzer/pull/9). [Граф Git](https://github.com/MaimeD666/DNS-Security-Analyzer/network) можно также открыть локально.

```bash
git fetch origin
git log --graph --decorate --oneline --all -60
```
