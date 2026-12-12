# Git для команды

Работаем в одном репозитории. На GitHub уже созданы четыре личные ветки и ветка сборки. Первым принимаем PR `plan/web-team` → `main` через **Create a merge commit**. Все пять веток начинаются от того же плана. Не используйте старую `plan/live-dns-tunneling`. Сроки и конкретные файлы указаны в [личном плане](docs/responsibilities.md).

## 1. Первый вход

Клонируйте один раз. Если папка уже есть, перейдите в неё и начните с git status.

```bash
git clone https://github.com/MaimeD666/DNS-Security-Analyzer.git
cd DNS-Security-Analyzer
git status -sb
git remote -v
git fetch origin
git config user.name
git config user.email
```

Убедитесь, что origin ведёт в общий репозиторий, рабочее дерево чистое, push выполняется с вашего аккаунта. Для привязки коммитов нужен подтверждённый адрес GitHub либо личный noreply из Settings → Emails. Если настройки чужие, замените значения в кавычках на свои и задайте их только в этом клоне.

```bash
git config --local user.name "Имя Фамилия"
git config --local user.email "ваш адрес из GitHub"
```

Выполните **одну** команду из своей строки. Если локальная ветка уже существует, используйте `git switch имя-ветки`.

| Кто | Первый переход |
| --- | --- |
| Степан | `git switch --track origin/feature/live-capture` |
| Илья | `git switch --track origin/feature/window-features` |
| Михаил | `git switch --track origin/feature/web-panel` |
| Кирилл | `git switch --track origin/feature/neural-model` |

## 2. Каждый рабочий день

Сначала проверьте имя ветки и чистоту дерева. Если есть свои незаписанные правки, разберитесь с ними до переключения или слияния. Выполняйте следующие команды только в своей ветке.

```bash
git status -sb
git fetch origin
git pull --ff-only
git merge origin/main
```

Если Git сообщает о расхождении локальной и удалённой личной ветки, остановитесь и покажите Кириллу `git status -sb` и `git log --oneline --graph --all -15`. При конфликте с main можно вернуться к состоянию перед слиянием через `git merge --abort`. Согласуйте конфликтующие строки с владельцем файла. Не перезаписывайте историю через force push, reset --hard или rebase опубликованных коммитов.

## 3. Сохранить результат и открыть PR

Пример Ильи. Подставьте файлы и смысл своей задачи. Запускайте тесты в окружении из [инструкции](docs/stack.md).

```bash
python -m unittest discover -s tests -p 'test_features.py' -v
git branch --show-current
git add dns_analyzer/features.py tests/test_features.py
git diff --cached --stat
git diff --cached --check
git diff --cached
git commit -m "Рассчитать признаки окна и проверить границу 10 секунд"
git log -1 --format='%h %an <%ae> %s'
git push
```

Каждый коммит отражает реальное изменение. После первого push проверьте в GitHub, что коммит связан с вашим профилем. Откройте **Draft pull request** из своей ветки в main. Дополнения и исправления отправляйте в ту же ветку, PR обновится автоматически. Укажите проверяющего из таблицы. Перед Ready for review обновитесь из main, повторите проверки и заполните шаблон PR. Не добавляйте ключи, личный трафик, большие датасеты и виртуальное окружение.

## 4. Очередь слияний

Все PR направлены в main. Автор не сливает собственный PR. Проверяющий воспроизводит тест, сверяет файлы с планом и оставляет результат в GitHub. Кирилл даёт сигнал следующему участнику после предыдущего слияния. Перед каждым слиянием автор подтягивает main по шагу 2, повторяет тесты и делает push. Если блоки независимы, Кирилл может переставить первые четыре PR. Сборка всегда последняя.

| Порядок | Ветка | Автор | Проверяет | Нажимает Merge |
| --- | --- | --- | --- | --- |
| 1 | feature/live-capture | Степан | Михаил | Кирилл |
| 2 | feature/window-features | Илья | Степан | Кирилл |
| 3 | feature/web-panel | Михаил | Кирилл | Кирилл |
| 4 | feature/neural-model | Кирилл | Илья | Илья |
| 5 | feature/integration | Кирилл | Степан, Михаил и Илья по своим блокам | Степан |

Используйте **Create a merge commit**. Squash и Rebase не выбирайте, ветки до защиты оставьте. В main напрямую не пушим. Это договорённость команды, а не блокировка GitHub.

## 5. Сборка и проверка истории

После четырёх PR Кирилл выполняет в чистом клоне с существующими удалёнными ветками следующие команды. Если локальная feature/integration уже есть, вторая команда заменяется на `git switch feature/integration`.

```bash
git fetch origin
git switch --track origin/feature/integration
git merge --ff-only origin/main
git push
```

Если fast-forward невозможен, проверьте, нет ли преждевременных изменений в integration или squash плана. Разберите историю с командой, сохраните обе стороны обычным merge после проверки. Затем выполните [план сборки](docs/responsibilities.md) и откройте пятый PR.

После финального PR каждый обновляет main. Для защиты сохраните ссылки на пять PR, авторские коммиты и слияния.

```bash
git switch main
git pull --ff-only origin main
git log --graph --decorate --oneline --all -60
git shortlog -sne --no-merges origin/plan/web-team..origin/main
git log --first-parent --merges --oneline origin/plan/web-team..origin/main
```

Сверьте четыре имени и привязку коммитов в GitHub. Если после слияния нашлась ошибка, автор делает отдельную ветку исправления от свежей main и новый PR. Не переписывайте уже принятую историю.
