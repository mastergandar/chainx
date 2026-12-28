# ChainX

Лёгкий self-hosted **Control Plane** для **Xray-core** с визуальным конструктором **Proxy / VPN цепочек в пару кликов**, встроенной проверкой и настройкой **DNS (включая DoH / DoT / DoQ)**, нативным экспортом подписок сразу под **Mihomo (`XKeen-Mihomo`)**, **Xray (`XKeen-Xray`)** и **Android**, а также **нулевой конфликтностью** с уже установленным `fscarmen/ArgoX`.

![Go 1.24](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)
![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![License MIT](https://img.shields.io/badge/License-MIT-34d399)
![Release v0.1.1](https://img.shields.io/badge/Release-v0.1.1-8b8cf7)

---

## Архитектура

Весь бэкенд и Web UI собраны в **один статический Go-бинарник** (~7 МБ, **0 внешних Go-зависимостей**, без Nginx, без Node.js в рантайме и без CGO).

```text
  Клиенты / Роутеры                    VPS (ChainX: /opt/chainx)
┌──────────────────────┐        ┌──────────────────────────────────────────┐
│ • XKeen-Mihomo       │───────▶│  chainx-panel (Go :48080, embedded SPA)  │
│ • XKeen-Xray         │        │   ├─ Web UI (/panel/) + REST API         │
│ • Android (FlClash / │        │   ├─ Подписки (/sub/<token>/...)         │
│   Hiddify / v2rayNG) │        │   ├─ Reverse proxy /cx-ws (без Nginx)    │
│ • Windows (Итерация 3)│       │   └─ DNS Prober (DoH/DoT/DoQ/UDP/TCP)    │
└──────────────────────┘        └────────────────────┬─────────────────────┘
                                                     │ генерирует config.json
                                ┌────────────────────▼─────────────────────┐
                                │  chainx-xray (Xray-core, API :40999)     │
                                │   ├─ 6 входов (порты 40001..40006)       │
                                │   ├─ Server-side 1-hop / 2-hop Cascade   │
                                │   │  (email: "<user>@<chainId>")         │
                                │   └─ Exit Pool (SS22 / HY2 / VLESS /     │
                                │      Trojan / SOCKS5 / WG / Direct)      │
                                └────────────────────┬─────────────────────┘
                                                     ▼
                                     [ Exit VPS / Интернет / DNS ]
```

---

## Ключевые возможности

### 1. Шесть базовых входных протоколов

| # | Протокол | Порт | Транспорт / Безопасность | UDP-режим | Назначение |
|---|---|---|---|---|---|
| 1 | **VLESS Reality Vision** | `40001` | TCP · Reality (`xtls-rprx-vision`) | `xudp` | Основной стабильный вход для веба и Android |
| 2 | **HY2 (Hysteria2)** | `40002` | UDP · QUIC + Port Hopping `52000:53000` | `native` | Лучший выбор для онлайн-игр и потерь на линии |
| 3 | **VLESS Reality gRPC** | `40003` | gRPC (`cx-grpc`) · Reality | `xudp` | Мультиплексированный резерв |
| 4 | **VLESS WS** | `127.0.0.1:40004` | WebSocket (`/cx-ws`) за Go proxy / Argo | `tcp` | «Неубиваемый» резерв через Cloudflare Argo |
| 5 | **VLESS xHTTP H2** | `40005` | XHTTP / HTTP/2 · Reality | `xudp` | Современная маскировка под HTTP/2 |
| 6 | **VLESS xHTTP H3** | `40006` | XHTTP / HTTP/3 · QUIC + SHA-256 pin | `native` | Быстрый прямой QUIC-транспорт |

### 2. Proxy / VPN Chain в пару кликов

В панели два режима построения цепочек:

* **⚡ Server-side Cascade (по умолчанию):**
  * 1-hop (`Вход → Exit 1`) и 2-hop (`Вход → Exit 1 → Exit 2` через `streamSettings.sockopt.dialerProxy`).
  * Работает **на тех же 6 базовых портах** благодаря детерминированной деривации учётных данных на пару `(user, chain)` и маршрутизации по `email: "<user>@<chainId>"` — открывать новые порты в firewall не нужно.
  * **Смена Exit-ноды в 1 клик** прямо в карточке цепочки — переписывает конфиг Xray, валидирует `xray run -test` и перезагружает `chainx-xray` **без перевыпуска подписок** у друзей.
* **🔒 Client-side E2E:**
  * Сквозной double-hop, который экспортируется прямо в клиентский конфиг (`dialer-proxy` в **Mihomo** и `sockopt.dialerProxy` в **Xray `04_outbounds.json`**).

#### Живой анализатор UDP / Gaming совместимости
Каждая цепочка отображается как **Signal-Path трасса** с цветовой индикацией:
* 🟢 **Gaming UDP OK** — нативный UDP на каждом звене (`HY2`, `xHTTP H3`, `SS-2022`, `WireGuard`, `Direct`).
* 🟡 **TCP / XUDP** — стабильно для веба и Discord, возможны микро-фризы при потерях пакетов.
* 🔴 **UDP-over-TCP (HoL-blocking)** — в цепочке есть `WS`/`Argo`/`MASQUE`/`SOCKS5`; подходит для браузера, не для шутеров.

### 3. Импорт Exit-нод в 1 клик
Встроенный парсер поддерживает:
* `vless://` (Vision, gRPC, WS, xHTTP, Reality `pbk`/`sid`/`sni`/`fp`)
* `hy2://` / `hysteria2://` (`mport`, `pinSHA256`, `insecure`, `obfs`)
* `ss://` (SIP002 Base64 и plain `2022-blake3-*`)
* `trojan://`
* `socks5://` (с опциональной авторизацией)
* **WireGuard** INI-конфиги (`[Interface]` / `[Peer]`)

Плюс встроенный замер TCP-задержки (`Проверить пинг`) по всему пулу выходов.

### 4. Проверка и настройка DNS (включая шифрованные)
* Pure-Go пробер (RFC 1035 wire-format) для **`DoH`** (RFC 8484), **`DoT`** (TLS `853`), **`UDP`**, **`TCP`**, а также проверка сетевой доступности для **`DoQ`** (QUIC/UDP `853` нативно используется в Mihomo/Xray).
* 6 пресетов из коробки: `Cloudflare DoH`, `Google DoH`, `Quad9 DoT`, `AdGuard DoQ`, `Cloudflare UDP (Bootstrap)`, `Google TCP`.
* **Ad-hoc проверка** своего DNS до сохранения, автоопределение протокола по схеме, замер пинга (`ms`), отображение версии TLS (`TLS 1.3` / `TLS 1.2`), бейдж **`🏆 Fastest`**, **детектор подмены (bogon IP)** (`0.0.0.0`, `127.x`, `10.x`, `192.168.x`, `100.64.x`).
* Роли `primary` / `fallback` / `bootstrap`, split-DNS домены (`geosite:google, discord.com`) и глобальные флаги (`QueryStrategy`, `Mihomo Mode: fake-ip | redir-host`, `DisableCache`, `DisableFallback`).
* Автоматически применяется в `xray/config.json` (VPS `+local`), в **Mihomo** (`dns:` + `nameserver-policy:`) и в **`03_dns.json` для XKeen-Xray**.

---

## Безопасное сосуществование с `fscarmen/ArgoX`

ChainX изначально спроектирован так, чтобы его можно было тестировать и держать **на том же VPS, где уже стоит ArgoX**:

| Ресурс | `fscarmen/ArgoX` | `ChainX` |
|---|---|---|
| Директория | `/etc/argox/` | `/opt/chainx/` |
| Systemd / OpenRC | `xray.service`, `argo.service` | `chainx-panel.service`, `chainx-xray.service`, `chainx-argo.service` |
| Порты входов | `30000..30011` (дефолт) | `40001..40006` |
| Xray gRPC API | `127.0.0.1:<api.listen>` | `127.0.0.1:40999` |
| Веб-панель / подписки | `nginx :8080` + `fcgiwrap` | Встроенный Go HTTP `:48080` (без Nginx) |
| `cloudflared` (Argo) | `/etc/argox/cloudflared` | `/opt/chainx/bin/cloudflared` (опционально) |
| HY2 Port Hopping | `50000:51000` (`comment: ArgoX`) | `52000:53000` (`comment: ChainX`) |

Скрипт `scripts/install.sh` выполняет pre-flight проверку через `ss`/`netstat` и `iptables -t nat -S PREROUTING`, не трогает `/etc/argox`, а при `--uninstall` удаляет только сервисы `chainx-*`, `/opt/chainx` и NAT-правила с комментарием `ChainX`.

---

## Быстрая установка

### Вариант 1 — Скрипт установки (Debian / Ubuntu / Alpine)

*(Под пользователем `root` — без `sudo`; если не под `root`, добавьте `sudo` перед `sh`.)*

```bash
# Стандартная установка (скачает последний релиз chainx + Xray-core):
curl -fsSL https://raw.githubusercontent.com/mastergandar/chainx/main/scripts/install.sh | sh

# С отдельным Cloudflare Argo Tunnel (отдельный /opt/chainx/bin/cloudflared):
curl -fsSL https://raw.githubusercontent.com/mastergandar/chainx/main/scripts/install.sh | sh -s -- --argo

# Свой бинарник или кастомные порты:
sh scripts/install.sh --binary ./chainx-linux-amd64 --base-port 41001 --panel-port 48080

# Посмотреть стартовый пароль администратора и ссылку подписки Owner:
journalctl -u chainx-panel -n 30 --no-pager

# Полное удаление ChainX (ArgoX не затрагивается):
curl -fsSL https://raw.githubusercontent.com/mastergandar/chainx/main/scripts/install.sh | sh -s -- --uninstall
```

### Обновление (`--update`)

Безопасно обновляет бинарник `/opt/chainx/bin/chainx` до последнего релиза с GitHub и перезапускает `chainx-panel` и `chainx-xray`. Данные в `/opt/chainx/data` и установленный `ArgoX` **не затрагиваются**:

```bash
curl -fsSL https://raw.githubusercontent.com/mastergandar/chainx/main/scripts/install.sh | sh -s -- --update
```

### Свой домен и бесплатный Let's Encrypt сертификат (`--cert-domain`)

Чтобы не светить голым IP в клиентах и получить настоящий бесплатный TLS-сертификат (с автопродлением через `acme.sh`):

1. В DNS вашего домена создайте A-запись (например, `node1.example.com → <IP_VPS>`) в режиме **DNS only** (серое облако в Cloudflare).
2. На VPS выполните (порт `80` должен быть свободен на момент выпуска):
   ```bash
   curl -fsSL https://raw.githubusercontent.com/mastergandar/chainx/main/scripts/install.sh | sh -s -- --cert-domain node1.example.com
   ```
3. В панели ChainX (**`ArgoX & Настройки`**) укажите `node1.example.com` в поле **«Публичный IP / домен VPS»** и сохраните.

*(Опционально панель и `/sub/*` можно дополнительно скрыть за постоянным **Cloudflare Argo Tunnel** с `--argo-token <TOKEN>`.)*

По умолчанию панель слушает только `127.0.0.1:48080` (для безопасности). Открыть её локально можно через SSH-туннель:

```bash
ssh -L 48080:127.0.0.1:48080 root@<IP_VPS>
# После чего откройте http://127.0.0.1:48080/panel/
```

### Вариант 2 — Docker Compose

```bash
git clone https://github.com/mastergandar/chainx.git
cd chainx
CHAINX_SERVER_HOST=<IP_VPS> docker compose up -d --build
docker logs chainx | tail -n 15
```

### Вариант 3 — Сборка из исходников

В репозиторий уже включён собранный фронтенд (`internal/server/dist/`), поэтому собрать бинарник можно одной командой даже без Node.js:

```bash
git clone https://github.com/mastergandar/chainx.git
cd chainx
CGO_ENABLED=0 go build -ldflags="-s -w" -o chainx ./cmd/chainx
```

Для пересборки Web UI:
```bash
cd web && npm install && npm run build
```

---

## Подключение клиентов

### XKeen-Mihomo (Keenetic + Entware)

Добавьте провайдер в `/opt/etc/mihomo/config.yaml`:

```yaml
proxy-providers:
  chainx:
    type: http
    url: "https://<ваш-домен-или-argo>/sub/<token>/mihomo-provider"
    interval: 3600
    path: ./providers/chainx.yaml
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 180
```

Полный конфиг с блоком `dns:`, `nameserver-policy:` и группой **`🚀 Auto-Best`** доступен по `/sub/<token>/mihomo`.

### XKeen-Xray (Keenetic + Entware)

Обновление `04_outbounds.json` и `03_dns.json` по cron с безопасной валидацией конфига:

```sh
curl -fsSL "https://<ваш-домен>/sub/<token>/xray-outbounds" -o /tmp/04_outbounds.json \
  && curl -fsSL "https://<ваш-домен>/sub/<token>/xray-dns" -o /tmp/03_dns.json \
  && cp /tmp/04_outbounds.json /opt/etc/xray/configs/04_outbounds.json \
  && cp /tmp/03_dns.json /opt/etc/xray/configs/03_dns.json \
  && xkeen -xtest && xkeen -restart
```

### Android / Windows (`FlClash`, `Hiddify`, `v2rayNG`, `Throne`)

* Универсальная ссылка (автодетект по `User-Agent`): `https://<домен>/sub/<token>`
* Base64 URI-список: `https://<домен>/sub/<token>/uri` (`?raw=1` — обычный текст)

---

## Переменные окружения

| Переменная | По умолчанию | Описание |
|---|---|---|
| `CHAINX_DATA_DIR` | `/opt/chainx/data` | Директория с `chainx.json`, сертификатами и `xray/config.json` |
| `CHAINX_LISTEN` | `127.0.0.1` | Интерфейс веб-панели |
| `CHAINX_PORT` | `48080` | Порт веб-панели и подписок |
| `CHAINX_XRAY_API_PORT` | `40999` | Loopback-порт Xray gRPC API |
| `CHAINX_XRAY_BIN` | `/opt/chainx/bin/xray` | Путь к бинарнику Xray-core |
| `CHAINX_SERVER_HOST` | `127.0.0.1` | Публичный IP или домен VPS (подставляется в подписки) |
| `CHAINX_ARGO_DOMAIN` | *(пусто)* | Домен Cloudflare Argo Tunnel для `VLESS WS` |
| `CHAINX_CDN` | `skk.moe` | Preferred Cloudflare CDN IP/домен |
| `CHAINX_ADMIN_PASS` | *(случайный)* | Стартовый пароль администратора при первом запуске |
| `CHAINX_DRY_RUN` | `false` | Режим без запуска/перезапуска Xray (для локальной разработки) |
| `CHAINX_SEED_DEMO` | `false` | Засеять демо-цепочки и пользователей при первом старте |

---

## Основные эндпоинты

### Публичные подписки (по токену пользователя)
* `GET /sub/{token}` — автодетект клиента (`Mihomo` / `URI`)
* `GET /sub/{token}/xkeen-mihomo` — **полный конфиг XKeen-Mihomo + Zashboard UI** (`tproxy-port: 1181`, `dns:`, `.mrs` rule-providers, сервисные группы с иконками, игровые группы **`🎯Delta Force (EU)`** и **`⚔️Path of Exile (EU)`**, `support-x25519mlkem768: true`)
* `GET /sub/{token}/mihomo-provider` — YAML `proxy-provider`
* `GET /sub/{token}/mihomo` — компактный `config.yaml` (вкл. `dns:` и `Auto-Best`)
* `GET /sub/{token}/xray-outbounds` — `04_outbounds.json` для XKeen-Xray
* `GET /sub/{token}/xray-dns` — `03_dns.json` для XKeen-Xray
* `GET /sub/{token}/uri` — Base64 URI-список (`?raw=1` для plain-text)

### REST API панели (`Authorization: Bearer <session>`)
* `POST /api/auth/login` · `POST /api/auth/logout` · `GET /api/health`
* `GET /api/state` · `PATCH /api/settings` · `POST /api/xray/reload`
* `PATCH /api/inbounds/{id}`
* `POST /api/exits/import` · `DELETE /api/exits/{id}` · `POST /api/exits/ping`
* `POST /api/chains` · `PATCH /api/chains/{id}/exit` · `DELETE /api/chains/{id}`
* `POST /api/users` · `PATCH /api/users/{id}` · `DELETE /api/users/{id}`
* `PATCH /api/dns` · `POST /api/dns/servers` · `PATCH /api/dns/servers/{id}` · `DELETE /api/dns/servers/{id}` · `POST /api/dns/probe`

---

## Roadmap

* [x] **Итерация 1:** единый Go-бинарник, Web UI, 6 протоколов, Server-side и E2E цепочки, анализатор UDP/Gaming, импорт URI/WG, проверка и настройка DNS (`DoH`/`DoT`/`DoQ`/`UDP`/`TCP`), Dual-Core подписки (`Mihomo` + `Xray/XKeen` + `Android`), изоляция от ArgoX.
* [ ] **Итерация 2:** полноценный gRPC hot-reload и сбор статистики трафика через `StatsService`, реальная авто-регистрация WARP MASQUE, лёгкий Edge-агент для **XKeen** (Entware `mipsle`/`arm`/`arm64`) с авто-откатом.
* [ ] **Итерация 3:** Windows Game Route Switcher (определение трафика до конкретного `.exe`, мгновенный сброс активных сокетов и переключение `Direct ↔ Туннель / Цепочка` в 1 клик).

---

## Благодарности / Credits

Огромное спасибо авторам и контрибьюторам проектов, на идеях и экосистеме которых строится **ChainX**:

* **[fscarmen/ArgoX](https://github.com/fscarmen/ArgoX)** — благодарность автору (`fscarmen`) за вдохновение архитектурой связки **Xray + Cloudflare Argo**, матрицей протоколов, идеями Hysteria2 Port Hopping / Realm и WARP MASQUE.
* **[Corvus-Malus/XKeen](https://github.com/Corvus-Malus/XKeen)** и форку **[jameszeroX/XKeen](https://github.com/jameszeroX/XKeen)** (а также автору оригинального XKeen `@Skrill_zerro`) — благодарность за развитие экосистемы прозрачного проксирования на роутерах **Keenetic / Entware**, под которую в ChainX уже реализован нативный экспорт `mihomo-provider`, `04_outbounds.json` и `03_dns.json` (а в Этапе 2 планируется прямой Edge-агент).
* **[XTLS/Xray-core](https://github.com/XTLS/Xray-core)** — за мощное прокси-ядро, Reality, XHTTP и `dialerProxy`.
* **[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)** — за гибкое ядро с `proxy-providers`, `dialer-proxy` и продвинутым DNS.

---

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
