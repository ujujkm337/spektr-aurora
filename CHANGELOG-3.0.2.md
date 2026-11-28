# Спектр Aurora 3.0.2 — кандидат исправления Super-mode

`versionCode=302` (выше опубликованного v3.0.1 / 301). Этот билд предназначен для повторного теста в России; он не считается исправленным до проверки на телефоне пользователя.

## Входной сигнал

Пользователь сообщил, что Gemini работает вне Super-mode, но не в нём, а YouTube и Telegram не работают на опробованных конфигурациях. CommonNet Work (`dns.commonnet.work`) назван стабильным для AI. Android Private DNS Quad9 не задаёт Xray resolver внутри Full-TUN: Xray использует собственный `dns` config. Сопоставление Quad9 с отказом YouTube не доказывает причинность.

## Изменения

- Добавлен CommonNet DoH как **точечный кандидат только для конкретных Gemini/AI-хостов**; статический bootstrap предотвращает резолв-цикл. Остальные домены используют публичные DoH fallback-резолверы.
- Удалены слишком широкие Gemini правила для `googleapis.com`, `gstatic.com` и `googleusercontent.com`. Они могли захватывать общие Google-сервисы и отправлять Android YouTube API (`youtubei.googleapis.com`) в пул Gemini.
- YouTube app API, embed API и CDN домены явно направлены в YouTube-пул. Пулы остаются балансируемыми, без закрепления сервиса за одним узлом.
- Telegram precheck использует `telegram.org`, который отвечает HTTP 200; корень `api.telegram.org` отвечает редиректом 302 и считался неуспешным нативным delay-probe. Предпроверка проверяет HTTPS-origin, не MTProto/DC.
- Диагностика в Super-mode теперь проходит через локальный Xray SOCKS bridge и проверяет Xray DNS/routing/egress для Telegram DC TCP/443, Telegram Web/ссылок, YouTube TCP fallback/API/CDN TLS, Gemini/API, ChatGPT и RU direct (`yandex.ru`, `www.gosuslugi.ru`). Отчёт копируется одной кнопкой.
- Диагностика явно различает DNS-only в Smart-DNS и SOCKS TCP/TLS проверки в Super-mode. Она не утверждает, что проверила Android-приложение, MTProto login, видеопоток/QUIC или весь TUN путь.

## Проверки

- `XraySelfTest`: 196 проверок, 0 ошибок.
- 30 конфигураций приняли нативный `xray run -test`.
- Протокольный тест CommonNet DoT/DoH и прежние SOCKS-lab проверки проходили в sandbox; они не являются тестом российской SIM/оператора.

## Остаётся подтвердить на телефоне

1. Gemini и ChatGPT в Super-mode.
2. YouTube TCP fallback, app API и фактическое воспроизведение (включая UDP/QUIC поведение).
3. Telegram DC соединение и вход в приложение, отдельно Telegram Web и `t.me`.
4. Прямой доступ к российским сайтам.
5. Повторить сравнение Super-mode on/off на той же мобильной сети; Android Private DNS менять только как отдельный фактор.

Результаты выше не подтверждают исправление до пользовательского device-verdict.
