# Спектр Aurora — Android VPN

**Последний патч:** v3.0.1 (`versionCode=301`), APK публикуется в GitHub Releases после проверки.

**Сборка v3.0:** `/home/user/Spektr-Aurora-SmartVPN-v3.0.apk` (arm64-v8a + armeabi-v7a, подписи v2 + v3).

---

## v3.0.1 — исправление по результатам проверки на устройстве

После отчёта «ChatGPT работает, Telegram/YouTube/Gemini — нет» устранена слишком грубая проверка узлов:

- отдельные живые проверки для Telegram API, Telegram Web (сюда же направлены `t.me`-ссылки), YouTube, Gemini и ChatGPT;
- отдельные least-ping пулы на основе только прошедших соответствующую проверку узлов;
- общий статус observatory gstatic больше не считается доказательством, что все сервисы доступны;
- HTTPS-проверки кандидатов используют тот же DoH-набор, что и VPN;
- UDP/443 (QUIC) теперь туннелируется по сервисному маршруту по умолчанию, а не молча отбрасывается.

Локально конфиги проверены `xray run -test`; живая проверка через SOCKS подтвердила маршруты в лабораторной сети. **Исправление ещё требует подтверждения на вашем телефоне и операторе.**

## Что нового в 2.0

### 1. Супер-режим (Ultra) — включён по умолчанию
Полноценный VPN-туннель на **Xray-core v26.11.9** (`AndroidLibXrayLite v26.11.26`, нативная `libgojni.so`):

| Компонент | Что делает |
|---|---|
| **Xray Full TUN** | Xray сам принимает `VpnService` fd через `xray.tun.fd` и забирает весь трафик в `tun` inbound |
| **Авто-VLESS** | 8 CDN-лент ключей + встроенный пул из **22 проверенных вручную** узлов (JP/HK/SG/DE/NL/FI/CA/US/AE). Планировщик ранжирует их по задержке |
| **REALITY + Vision** | `flow=xtls-rprx-vision`, `pbk`/`sid`/`spx`, XHTTP/splithttp, WS, gRPC, HTTPUpgrade, RAW/TCP |
| **DPI-обход (TLS Fragment)** | `streamSettings.finalmask` фрагментирует ClientHello внутри прокси-туннеля; отдельного direct/freedom обхода нет |
| **QUIC** | UDP:443 по умолчанию идёт через проверенный сервисный пул, не отбрасывается локально; TCP fallback остаётся клиенту |
| **Tor-мост** | Локальные `127.0.0.1:10808` (SOCKS5) и `127.0.0.1:10809` (HTTP) — Orbot, Telegram-proxy, `.onion` |
| **Split-Bypass РФ** | `.ru`, `.рф`, `.su`, Яндекс, VK, банки + 38 приложений на уровне `addDisallowedApplication` → 0 мс, напрямую |
| **Telegram CIDR** | 8 диапазонов `149.154.160.0/20`, `91.108.0.0/16` и др. всегда через туннель |
| **Smart-DNS** | Весь движок 1.0 остался: 29+ DoH/DoT-серверов, hedged-резолвинг, анти-ECH/geo-leak |
| **Ноль `.dat`** | Никаких geoip.dat/geosite.dat — вся маршрутизация на regex/доменах/IP |

### 2. Система слежки (Live Watchdog)
Поток `spektr-watchdog` каждые 30 с:
- читает `queryAllOutboundTrafficStats()` (uplink/downlink по тегу `proxy`),
- меряет `measureDelay()` до `gstatic/generate_204`,
- если трафик не растёт >90 с **или** задержка >2500 мс → **zero-downtime hot-swap** на следующий узел тёплого пула с **свежим TUN fd** (Xray дублирует fd внутри себя, поэтому каждый цикл получает собственный дескриптор).

### 3. Исправленные краши 1.0
| Причина | Было | Стало |
|---|---|---|
| `NetworkOnMainThreadException` при старте/стопе | `stopVpnInternal()` / `startVpnInternal()` вызывались прямо из `onStartCommand()` | `startForeground()` сразу, вся тяжёлая работа — в `bgExecutor` |
| Падение при закрытии DoT-сокетов | `VpnStateBus.bindServiceRouter()` → `old.shutdown()` на Main | закрытие вынесено в отдельный поток `spektr-router-cleanup` |
| Падение на уведомлении | `Notification.Action.Builder(0, ...)` | валидная векторная иконка `R.drawable.ic_stat_spektr` |
| `stopSelf()` при деградации | убивал сервис посреди старта | `teardownUltraSilently()` — без остановки сервиса |

### 4. Отказоустойчивость туннеля
После старта ядра выполняется **SOCKS5-handshake проверка** через `127.0.0.1:10808` до `gstatic.com`. Если мост за 9 с не поднялся — прозрачный откат в Smart-DNS-режим (пользователь не остаётся с «чёрной дырой» вместо интернета).

### 5. UI и быстрый доступ
- **Главный экран:** новая строка «Супер-режим · Xray TUN» с живым именем узла и точкой состояния; телеметрия в пилюле показывает трафик ↓/↑, пинги и число авто-переключений.
- **Центр маршрутизации → 4-й таб «Супер-режим»:** переключатель Ultra, живой статус туннеля, тумблеры Watchdog и DPI-Fragment, вставка своего ключа (`vless://`, `trojan://`, `ss://` с проверкой SNI), кнопка «Добавить виджет на главный экран» и «Добавить кнопку в шторку».
- **Виджет** `SpektrWidgetProvider` — 1 тап на рабочем столе включает/выключает VPN, показывает узел и задержку.
- **Плитка в шторке** уже существовала; теперь её подпись меняется на «Супер-режим · <узел>».

---

## Технические проверки

```
=== SPEKTR XRAY CORE SELF-TEST ===
Checks: 188   Failures: 0
[INFO] 22 seed configs + singleton/4/8-node service-aware ladders + DoH probe config validated with native xray -test
=== XRAY SELF-TEST PASSED 100% ===
```

- **Живой SOCKS5-мост через реальный JP-узел:** `HTTP 204`, 389 мс (`curl --socks5-hostname 127.0.0.1:10808 https://www.gstatic.com/generate_204`).
- **Нативный `xray run -test`:** `Configuration OK` для всех 22 конфигов.
- **Последний APK:** ожидаемые метаданные v3.0.1 — `versionCode=301`, `versionName=3.0.1-Aurora`, `minSdk=24`, `targetSdk=34`; после сборки проверяются `apksigner` и ABI arm64-v8a/armeabi-v7a.

## Сборка

```bash
cd /home/user/SpektrVPN
./build_apk.sh          # → /home/user/Spektr-Aurora-SmartVPN-v3.0.1.apk
```

Скрипт собирает всё в `/home/user/.cache/apk-build` (на большом диске, не в маленьком `/tmp`), декирует все зависимости одним проходом d8, пакует нативные `.so`, выравнивает zipalign и подписывает v1+v2+v3.

**Повторная сборка без интернета:** `app/libs/native-libs.tar.gz` содержит обе `libgojni.so`; если его нет — скрипт автоматически распакует `.so` из уже собранного APK.

## Структура

```
app/src/main/java/app/spektr/smartdns/
├── dns/     Smart-DNS движок 1.0 (29+ серверов, hedged-резолвинг, анти-ECH)
├── model/
├── ui/      Aurora Borealis:, MainActivity, ControlCenterDialog (4 таба), шейдеры
├── vpn/     SpektrVpnService (2 режима), SpektrWidgetProvider, SpektrTileService, VpnStateBus
└── xray/    ядро 2.0
    ├── VlessNode / VlessUriParser     парсинг vless/trojan/ss + фильтр «приманок» ТСПУ
    ├── SeedVlessCatalog               22 проверенных узла
    ├── VlessKeyHarvester              8 CDN-лент + нативный deep-probe → Top-5 пул
    ├── XrayConfigBuilder              генератор Xray v26 JSON (tun/SOCKS/HTTP/fragment/split)
    ├── XrayEngine                     обёртка libv2ray (всё вне Main-треда)
    ├── XrayHealthChecker              SOCKS5-handshake проверка моста + откат
    ├── TrafficStatsParser             разбор строки статистики
    └── TrafficWatchdog                «Система слежки» + hot-swap на свежий fd
```

## Известные ограничения
- v3.0.1 пока **не подтверждён на вашем телефоне/операторе**. При подключении приложение отдельно проверяет сервисные домены; проверка может занять до 12 с. Не заявлять о полном исправлении до device verdict.
- Если оператор блокирует сам REALITY-узел, Watchdog переключит на резерв, но при полном отвале всех 22 узлов останется Smart-DNS.
- Виджет на Android 8+ добавляется через `requestPinAppWidget`; на старых лаунчерах — вручную через меню «Виджеты».

---

## Сборка из исходников

⚠️ **В публичном репозитории нет живых VLESS-ключей.** Файл
`app/src/main/java/app/spektr/smartdns/xray/SeedVlessPrivate.java` намеренно
исключён через `.gitignore`: опубликованные ключи блокируются в течение
нескольких дней, после чего приложение остаётся без заготовок.

Без этого файла проект **собирается и работает** — узлы добываются
harvest-модулем во время работы (`VlessKeyHarvester` → `NodeSelector`).
Если нужен встроенный пул: скопируйте
`SeedVlessPrivate.java.example` → `SeedVlessPrivate.java` и вставьте свои URI.

```bash
# 1. окружение (JDK 17 + Android SDK 34 + build-tools 34.0.0)
bash tools/setup_build_env.sh

# 2. нативные библиотеки Xray-core
bash tools/build_libv2ray_jar.sh

# 3. сборка APK
bash build_apk.sh     # → Spektr-Aurora-SmartVPN-v3.0.1.apk
```

Нужны `app/libs/*.jar` (okhttp, okio, kotlin-stdlib, libv2ray, tor-android,
jtorctl) — они не в git, качаются Step 1–2 либо из вкладки Releases.

**Подпись.** `spektr-release.jks` в репозиторий не входит. Соберите свой
keystore или дайте `build_apk.sh` сгенерировать новый — тогда обновления
«поверх» официального APK не встанут, только чистая установка.

## Что нового в 3.0.0

* Telegram/YouTube/Gemini и ChatGPT маршрутизируются через Xray, RU-сайты — напрямую.
* Встроенный Tor (`libtor.so`, отдельный процесс `:tor`), `.onion` через VPN.
* Автовыбор узлов, Smart-DNS fallback и видимый статус подключения.

## Сборка и проверки v3.0.1

- `XraySelfTest`: 188 проверок, 0 ошибок; singleton/4/8-узловые service-aware и DoH probe-конфиги приняты нативным `xray run -test`.
- В лабораторной сети HTTPS через новый сервисный роутинг повторён трижды: Telegram API/Web/`t.me`, YouTube, Gemini и ChatGPT отвечали.
- На реальном телефоне/операторе результат пока должен подтвердить пользователь; это не заявляется как уже проверенное устройство.
