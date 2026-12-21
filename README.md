# ncmanager

Управление WireGuard-пирами на роутерах Keenetic через веб-интерфейс и RCI API.

**Текущая версия:** v1.23.0

## Changelog

См. [CHANGELOG.md](CHANGELOG.md).

## Возможности

- Создание/удаление пиров WireGuard
- Автоматическая настройка WireGuard интерфейса на роутере Keenetic через RCI (импорт .conf файла)
- Авторизация на KeeneticOS/NetcrazeOS до 5.1 (x-ndw2) и 5.2.x (x-ndw4-interactive, Argon2id + HMAC-SHA3-512)
- Установка компонентов роутера (wireguard, dns-tls) — пакетная установка с одной перезагрузкой
- Настройка DoT-серверов (Quad9, Cloudflare, Яндекс с доменной фильтрацией)
- DNS-маршрутизация: доменные и CIDR-правила, применяемые к каждому пиру отдельно
- Библиотека пресетов DNS-маршрутов (75+ категорий)
- Резервное копирование и восстановление (вкладка «Бэкап») — полный ZIP со всеми данными, atomic restore
- HTTPS с автоматическим выпуском сертификата Let's Encrypt: HTTP-01 или DNS-01 через Cloudflare (A-запись создаётся автоматически), порт 443 по умолчанию, автопродление
- Аутентификация по паролю с токенами; до авторизации отдаётся только минимальная страница входа — интерфейс, статика и API скрыты
- Светлая/тёмная тема (как awg-manager), сохранение выбора в localStorage
- Статус WireGuard (handshake, трафик, endpoint), индикатор оплаты пиров
- Автозапуск AmneziaWG интерфейсов после импорта и восстановления
- Amnezia WG: установка, проверка обновлений `amneziawg-tools` и ядерного модуля (`git ls-remote`, кэш 6 часов) и кнопка «Обновить Amnezia WG» при наличии новой версии
- Транслитерация кириллицы в именах пиров для VPN-интерфейсов на роутере
- Корректное применение новой подсети сервера (перезапись wg0.conf + принудительный перезапуск интерфейса)
- Заголовок «Пиры» показывает: интерфейс, IP, общее количество пиров и неоплаченных

## Требования

- Linux amd64 (Debian/Ubuntu)
- Права root (устанавливаются через deb)
- Роутер Keenetic с RCI (KeeneticOS 5.x+, поддержка DNS-over-TLS и WireGuard)

## Установка

### APT-репозиторий (рекомендуется)

```bash
# Импорт ключа
curl -fsSL http://deb.augin.ru/signing-key.gpg | sudo gpg --dearmor \
  -o /usr/share/keyrings/augin.gpg

# Добавление репозитория
echo "deb [signed-by=/usr/share/keyrings/augin.gpg] http://deb.augin.ru/ stable main" \
  | sudo tee /etc/apt/sources.list.d/augin.list

# Установка
sudo apt update
sudo apt install ncmanager
```

После установки автоматически обновляется при выходе новой версии:
```bash
sudo apt update && sudo apt upgrade ncmanager
```

### Deb-пакет вручную

Скачайте последний `.deb` из [Releases](https://github.com/augin/ncmanager/releases):

```bash
sudo dpkg -i ncmanager_<version>.deb
sudo apt-get install -f
```

IP forwarding включится автоматически, сервис `ncmanager` запустится сам.

## Запуск

Сервис уже запущен после установки `.deb`.  
Для ручного управления:

```bash
sudo systemctl restart ncmanager
```

По умолчанию:
- Веб-интерфейс: `8080`
- WireGuard порт: `51820`
- Интерфейс: `wg0`
- Рабочая директория: `/var/lib/ncmanager`
- Глобальные настройки: `/var/lib/ncmanager/data/config.json`
- Пиры: `/var/lib/ncmanager/data/peers.json`
- DNS-маршруты: `/var/lib/ncmanager/data/dns-routes.json`
- Конфигурация WG: `/etc/wireguard/wg0.conf`
- Логи: `/var/log/ncmanager/` (`ncmanager.log`, `peer-vpn-*.log`, `components-apply.log`, `dns-apply.log`, `amnezia-install.log`, `entware-apply.log`)


## Первый запуск

1. Откройте `http://<ваш-сервер>:8080` в браузере.
2. Введите пароль (по умолчанию: `admin`).
3. Добавьте первого пира через «Добавить пира».
4. Укажите домен роутера, логин и пароль от веб-интерфейса Keenetic.
5. Нажмите «Настроить компоненты» — установятся wireguard, dns-tls и компоненты OPKG (opkg, kmod-модули Netfilter/Xtables/fs/Traffic Control — при наличии в прошивке), одна перезагрузка.
6. Нажмите «Настроить VPN» — импорт конфигурации через RCI.
7. Нажмите «Настроить DNS» — пропишутся DoT-серверы.
8. Нажмите «Установить Entware» — Entware развернётся во внутренней памяти роутера, а его пароль (SSH `root`) станет равен паролю роутера.

## Настройка роутера Keenetic

Для настройки через RCI укажите для пира:
- Домен роутера (`Router Domain`)
- Логин и пароль от веб-интерфейса роутера
- Имя интерфейса (по умолчанию `Wireguard0`)

### Кнопки управления

| Кнопка | Действие |
|--------|----------|
| **Настроить компоненты** | Устанавливает компоненты `wireguard` и `dns-tls`, а также компоненты OPKG: `opkg` («Поддержка открытых пакетов» — нужен для Entware), `opkg-kmod-netfilter`, `opkg-kmod-netfilter-addons`, `opkg-kmod-fs`, `opkg-kmod-tc` — устанавливаются, только если есть в каталоге прошивки. Пакетная установка — роутер перезагружается один раз. |
| **Настроить VPN** | Импортирует .conf на роутер, настраивает peer (endpoint, allowed-ips, keepalive), активирует интерфейс. |
| **Настроить DNS** | Прописывает DoT-серверы: Quad9 (9.9.9.9), Cloudflare (1.1.1.1), Яндекс (77.88.8.8 с доменами ru, su, рф). |
| **Установить Entware** | Разворачивает Entware во внутренней памяти роутера. Перед установкой внутреннее хранилище готовится NDMS-командами через RCI `parse`: `no opkg disk` → `no system mount storage:` → `erase storage:` → `system mount storage:`. Затем `opkg disk storage:/ <url>` (URL установщика подбирается по архитектуре из `show/version`), ход установки транслируется из системного лога роутера, затем пароль Entware (SSH `root`, порт 222) меняется на пароль роутера — сначала CLI-командой `exec sh` через `/webcli/parse`, запасной путь — SSH, результат подтверждается входом с новым паролем. Кнопка активна, только если компонент OPKG установлен и Entware ещё не установлен. Во время установки доступна кнопка «Отменить установку» — прерывает ожидание и сетевые операции, статус переходит в `cancelled`. |
| **Установить firc** | Ставит [firc](https://github.com/hoaxisr/firc) пакетом Entware из `repo.hoaxisr.ru`: цель opkg подбирается по архитектуре (`aarch64-k3.10` / `mipsel-k3.4` / `mips-k3.4`), источник дописывается в `/opt/etc/opkg.conf`, `opkg update` и `opkg install` идут в фоне роутера с сентинел-файлами в `/opt/var`, результат проверяется по файлам. Кнопка активна, только если Entware установлен, а firc ещё нет. |
| **Настроить маршрутизацию firc** | Импортирует правила со страницы «DNS маршрутизация» в firc: маршрут → группа firc, домен → правило `namespace` (с поддоменами), подсеть → `subnet`/`subnet6`. Генерируется `groups.yaml` и заливается механизмом внутреннего хранилища Keenetic (`/rci/put` + `/fui`) в хранилище Entware — его имя берётся из значения `disk` узла `opkg` (`storage:/`, `OPKG:/`, …; корень хранилища всегда `/opt`), затем `S99firc restart`; при неудаче заливки файл пишется через RCI exec (base64-чанки). Старый файл сохраняется в `groups.yaml.bak`. Интерфейс группы — из данных пира, в kernel-имени (`nwg0`) через RCI `system-name`. Кнопка активна, только если firc установлен. |
| **Настроить DNS-маршрутизацию** | Создаёт списки доменных имён и правила маршрутизации на роутере. |
| **Скачать бэкап** | Создаёт ZIP-архив с настройками, пирами, ключами, конфигами WireGuard и AmneziaWG. |
| **Восстановить из файла** | Восстанавливает состояние из ZIP-бэкапа: настройки, пиры, конфиги интерфейсов, автозапуск. |

### RCI-форматы

ncmanager использует следующие RCI-команды, проверенные на реальных роутерах KeeneticOS 5.x:

**Установка компонентов:**
```json
{"components":{"install":[{"component":"wireguard"},{"component":"dns-tls"}]}}
{"components":{"commit":{}}}
```

**Установка Entware (внутренняя память):**
```json
{"opkg":{"disk":"storage:/","url":"https://bin.entware.net/aarch64-k3.10/installer/aarch64-installer.tar.gz"}}
```
`url` — установщик под архитектуру роутера (`aarch64`/`mips`/`mipsel` берётся из `show/version`); ход установки читается из `/ci/log`.

**Смена пароля Entware (CLI-команда `exec`):**
```
Синтаксис CLI:  exec {path} [{arg1} [{arg2} … [{arg8}]]]
RCI напрямую:   POST /rci/  {"exec":{"path":"sh","arg1":"-c","arg2":"<скрипт>"}}
Веб-CLI:        POST /webcli/parse   ← текстовая форма, например exec sh -c '<скрипт>'
```
RCI-вариант отправляется первым (аргументы уходят строками JSON — кавычек нет вообще). Формат `/webcli/parse` документируют негласно, поэтому ncmanager пробует несколько транспортов (text/plain, JSON `command`/`cmd`, form, GET) и форм обёртки команды, а рабочую пару определяет по результату (вывод `echo` в ответе); ответ с паролем в лог не пишется. Запасной путь — SSH на 222-й порт.

Сам скрипт учитывает окружение Entware на Keenetic: пароль лежит в **`/opt/etc/passwd`** (NDMS-шный `/etc/passwd` доступен только на чтение, у root там `*`), инструменты — в `/opt`, которого нет в `PATH`, поэтому все пути абсолютные: сначала `/opt/bin/passwd`, затем `busybox cryptpw` + перезапись `/opt/etc/passwd`. После смены хэш **перепроверяется на роутере** (`verified=yes/changed`), плюс результат может подтвердиться входом по SSH с новым паролем — это важно, когда SSH недоступен снаружи (KeenDNS отдаёт только HTTP).

**DoT-серверы:**
```json
{"dns-proxy":{"tls":{"upstream":[
  {"address":"9.9.9.9","fqdn":"dns.quad9.net"},
  {"address":"77.88.8.8","fqdn":"common.dot.dns.yandex.net","domain":"ru"}
]}}}
```

**DNS-маршруты:**
```json
{"object-group":{"fqdn":{"group_p1":{"include":[{"address":"example.com"}]}}}}
{"dns-proxy":{"route":[{"group":"group_p1","interface":"Wireguard0","auto":true}]}}
```

## Резервное копирование и восстановление

Вкладка «Бэкап» позволяет создать полный архив состояния ncmanager и восстановить его на другом сервере.

### Что попадает в бэкап

- `data/config.json` — глобальные настройки (порт, подсеть, DNS, интерфейс, TLS)
- `data/peers.json` — все пиры с ключами, allowed-ips, router-credentials
- `data/dns-routes.json` — DNS-маршруты
- `data/server_private.key` — приватный ключ WireGuard-сервера
- `data/.auth` — хеш пароля администратора
- `data/.secret` — HMAC-секрет для токенов
- `presets/dns-routes.json` — пресеты DNS-маршрутов (каталог из [awg-manager](https://github.com/hoaxisr/awg-manager))
- `/etc/wireguard/*` — все файлы конфигурации WireGuard
- `/etc/amnezia/amneziawg/*.conf` — конфиги AmneziaWG интерфейсов

### Восстановление

При восстановлении из .zip:
1. Все перечисленные файлы записываются на свои места
2. `wg0.conf` регенерируется из актуальных настроек и поднимается через `wg-quick`
3. AmneziaWG интерфейсы поднимаются через `awg-quick up` и регистрируются в systemd для автозапуска (`systemctl enable --now awg-quick@<name>`)
4. Интерфейсы, присутствовавшие в бэкапе, будут активны после восстановления

### Примечания

- Бэкап содержит конфиденциальные данные (приватные ключи, пароли). Храните архив в защищённом месте.
- `templates/`, `static/` и `ncmanager.service` в бэкап не попадают — они поставляются с пакетом.
- `/tmp/*` логи и временные файлы в бэкап не попадают.

## Остановка

```bash
sudo wg-quick down wg0
```

## Структура проекта

```
/var/lib/ncmanager/
├── data/
│   ├── config.json        # Глобальные настройки (создаётся автоматически)
│   ├── peers.json         # Пиры (создаётся автоматически)
│   └── dns-routes.json    # DNS-маршруты (создаётся автоматически)
├── presets/
│   └── dns-routes.json    # Пресеты DNS-маршрутов
├── static/                # Веб-интерфейс
├── templates/             # HTML-шаблоны
└── ncmanager.service      # systemd unit

/usr/local/bin/ncmanager   # Бинарник
/etc/wireguard/wg0.conf    # Конфигурация WireGuard
```

## API

Все endpoints кроме `/` и `/api/version` требуют базовую аутентификацию.

| Метод | Endpoint | Описание |
|-------|----------|----------|
| GET | `/api/version` | Версия приложения (публичный) |
| GET | `/api/status` | Статус WireGuard |
| GET | `/api/config` | Текущая конфигурация |
| POST | `/api/config/save` | Сохранить конфигурацию |
| POST | `/api/peers` | Создать пира |
| DELETE | `/api/peers/{id}` | Удалить пира |
| GET | `/api/peers/{id}/config` | Скачать .conf файл |
| POST | `/api/peers/keenetic/{id}` | Настроить VPN на роутере Keenetic |
| POST | `/api/peers/keenetic-dns/{id}` | Настроить DoT-серверы |
| POST | `/api/peers/keenetic-dns-routes/{id}` | Настроить DNS-маршрутизацию |
| POST | `/api/peers/keenetic-components/{id}` | Установить компоненты роутера |
| POST | `/api/components/apply` | Установить компоненты (альтернативный endpoint) |
| GET | `/api/components/apply/status` | Статус установки компонентов |
| GET | `/api/peers/keenetic-entware-status/{id}` | Состояние Entware: поддерживает ли роутер установку и не установлен ли уже |
| POST | `/api/entware/apply` | Установить Entware во внутреннюю память и сменить его пароль на пароль роутера |
| GET | `/api/entware/apply/status` | Статус и лог установки Entware |
| POST | `/api/entware/apply/cancel` | Отменить текущую установку Entware |
| GET | `/api/peers/firc-status/{id}` | Состояние firc: установлен ли Entware (поддержка) и не установлен ли уже firc |
| POST | `/api/firc/apply` | Установить пакет firc из repo.hoaxisr.ru |
| GET | `/api/firc/apply/status` | Статус и лог установки firc |
| POST | `/api/firc/import-routes` | Импортировать маршруты «DNS маршрутизации» в firc (groups.yaml + перезапуск демона) |
| GET | `/api/firc/import-routes/status` | Статус и лог импорта маршрутов в firc |
| GET | `/api/dns/routes` | Список DNS-маршрутов |
| POST | `/api/dns/routes/create` | Добавить DNS-маршрут |
| POST | `/api/dns/routes/update` | Обновить DNS-маршрут |
| POST | `/api/dns/routes/delete` | Удалить DNS-маршрут |
| POST | `/api/dns/routes/apply` | Применить DNS-маршруты к роутерам |
| GET | `/api/dns/apply/status` | Статус применения DNS-маршрутов |
| GET | `/api/presets/dns-routes` | Пресеты DNS-маршрутов |
| POST | `/api/backup/create` | Скачать резервную копию (ZIP) |
| POST | `/api/backup/restore` | Восстановить из резервной копии (ZIP) |


## Лицензия

MIT
