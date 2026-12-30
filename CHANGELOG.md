# История изменений Nebula

## v3.8.3
### Исправления — Совместимость DPI-обхода (Запретки) с Telegram Proxy и защита от 16КБ дропа Cloudflare TLS
- **Устранён конфликт запретки (`NebulaPacketSession`) с собственным Telegram WS/H2 Proxy:**
  - Хосты `kws1..5.*` и `kws1-1..5-1.*` теперь исключены из DPI-десинка запретки (`FastPassthrough`). Ранее из-за пересечения IP Cloudflare (`104.21.*`, `172.67.*`, `188.114.96.*`) с `ipset-all.txt` запретка десинкала собственный `HTTP:80 /apiws` и пробивала только `ClientHello` для `HEAD /api`, маскируя 16КБ ТСПУ-дроп Cloudflare TLS.
- **Детектор 16КБ ТСПУ-дропа при скачивании медиа:**
  - В `CfH2MediaBridge` добавлен таймаут чтения тела ответа (`10с`), а в `BridgeWsAsync` — watchdog зависания медиа-потока по TLS (`18с`). Если загрузка фото/ГС/видео замирает посреди файла (классический 16КБ дроп CF TLS), прокси мгновенно переводит медиа-каналы на быстрый `CF Proxy HTTP:80` (полное MTProto-шифрование сохранено).
- **Разделение DNS `NXDOMAIN` и блокировки TLS:**
  - Недоступные по DNS провайдера домены из пула теперь получают 10-минутный cooldown и не сбивают автоопределение маршрута.
- **Автоочистка зомби-сокетов при вкл/выкл VPN и смене сети:**
  - `NebulaSentinelService` теперь отслеживает `NetworkAddressChanged` (переключение VPN / смена IP-интерфейса) и автоматически перепрогревает пул TG Proxy, а `RawWebSocketClient.IsClosed` проверяет реальное состояние сокета через неблокирующий `Poll`.
- **Миграция старых профилей (схема v7):** автоматически отключается устаревший агрессивный `SendResetOnSilentDrop`, оставшийся у пользователей со старых версий `nebula.json`.

## v3.8.2
### Исправления — Загрузка медиа, ГС, видео и файлов в Telegram Proxy (устранение зависания на 0%)
- **Автоопределение блокировки Cloudflare TLS:443 у провайдеров РФ и мгновенный переход на CF Proxy HTTP:80:**
  - Ранее на российских провайдерах с дропом Cloudflare TLS (`104.21.* / 172.67.*:443`) каждое медиа-подключение Telegram висело по 8–22 секунды в таймаутах preflight и рвалось до начала скачивания (вечный `0%`).
  - Теперь при старте прокси выполняется быстрый параллельный preflight (2.5с): если TLS:443 к Cloudflare режется ТСПУ, включается глобальный circuit-breaker (90с) и все медиа-потоки DC1–DC5 за ~120–350 мс идут напрямую через дуплексный `CF Proxy WebSocket (HTTP:80)` с полным сохранением сквозного MTProto + AES-256-CTR шифрования.
- **Полностью переписан `CfH2MediaBridge` (HTTP/2 Media-ускоритель v2) с движком Replay/Poll-восстановления:**
  - Добавлен автоматический цикл `Replay/Poll` (история последних зашифрованных MTProto-пакетов + дотягивание отложенных сервером Telegram чанков `upload.file` после `new_session_created` / `msgs_ack`), ротация зависших слотов загрузки (capacity rotation), 65-секундный таймаут long-poll, корректная обработка 4-байтных транспортных ошибок MTProto (`-404/-429`), IPv4-приоритетное подключение и случайный padding (`0..3 Б`) для `PaddedIntermediate` (`dd`-secret).
- **Исправлена утечка жизненного цикла `_h2Media` при перезапуске TG Proxy:**
  - Ранее выключение или перезапуск Telegram Proxy (`StopAsync` / `RestartAsync` / пробуждение после сна) безвозвратно уничтожал внутренний `HttpClient` HTTP/2-моста; теперь при каждом старте и восстановлении Sentinel создаётся свежий экземпляр.
- **Обновлён Telegram DC Radar:** автоматический fallback на проверку `CF Proxy HTTP:80`, чтобы корректно отображать доступность всех 5 дата-центров (DC1–DC5) на провайдерах с блокировкой CF TLS.

## v3.8.1
### Исправления автообновления
- **Исправлена ложная ошибка «Скачивание обновления отменено»:** ранее сетевой таймаут `HttpClient` (`TaskCanceledException`) ошибочно воспринимался как нажатие кнопки «Отмена» и обрывал загрузку без повтора.
- **Автоповторы (до 4–5 попыток) и защита от зависания потоков:** пробный запрос и каждый из 4 потоков загрузки теперь автоматически переподключаются при случайном DPI RST или 25-секундном подвисании TCP-потока с докачкой с точного байта (без потери уже скачанного).

## v3.8.0
### Новое — Расширенная база заблокированных в РФ софтов, приложений, игр и сайтов
- **6 новых пакетов в «AI Unlocker и Гео-обход» (теперь 13 пакетов — работают и в браузерах через PAC, и в десктопных приложениях через Zero-MITM SNI-роутер `127.0.0.2:443`):**
  - **Дизайн и работа:** Figma, Canva, Miro, Adobe Creative Cloud, Notion, Behance, Dribbble, Framer, Linear, Grammarly, DeepL.
  - **Игры и лаунчеры:** Brawl Stars / Supercell, Epic Games Store, EA App, Ubisoft Connect, Battle.net, Rockstar, NexusMods, CurseForge, Modrinth, Xbox, PlayStation, Nintendo.
  - **Софт, драйверы и разработка:** Docker Hub, JetBrains IDE, драйверы Intel / NVIDIA / AMD, Dell, HP, Cisco, VMware, Oracle, Atlassian / Jira / Trello, LinkedIn, Medium, Coursera, Udemy, Vercel, Supabase.
  - **Кино, аниме и медиа:** Netflix, Crunchyroll, Tidal, Deezer, Patreon, Vimeo, SoundCloud, IMDb.
  - **Соцсети:** Instagram, Threads, X (Twitter), Facebook, Reddit, Quora, Pinterest.
  - **Связь и рабочие чаты:** Slack, Zoom, WhatsApp Web, Signal, Viber, Google Meet, Element / Matrix.
- **7 новых DPI-пакетов в «Домены и списки» (теперь 18 пакетов, 100% скорости тарифа напрямую через Nebula Core):**
  - Мессенджеры и звонки (`WhatsApp, Viber, Signal, Element, TeamSpeak, Slack, Zoom`), Моды / Minecraft / FACEIT (`NexusMods, CurseForge, Modrinth, Minecraft, FACEIT, Supercell, Itch.io, GOG`), Аниме / кино / книги (`Shikimori, Crunchyroll, MangaDex, Patreon, Rutracker, Flibusta, Archive`), Дизайн и работа, Драйверы и облака (`Intel, NVIDIA, AMD, JetBrains, Adobe, Docker, Mega, Proton, Dropbox`), Музыка (`Bandcamp, SoundCloud, Spotify, Tidal, Deezer`), Знания и форумы (`Wikipedia, Archive.org, StackOverflow, Reddit, Medium, Quora`).
- **Кнопки быстрого выбора в 1 клик:** в «AI Unlocker и Гео-обход» добавлены **`Софт, Игры и Дизайн`** и **`Максимум (Все 13)`**, а в «Домены и списки» — **`Все`** / **`База`**.
- **Умный оркестратор расширен до 78 CDN-семейств** (добавлены TikTok CDN, Figma, Notion, Canva, Miro, NexusMods, CurseForge, Modrinth, Supercell, FACEIT, Docker, JetBrains, NVIDIA, Intel, Bandcamp, Archive.org).

## v3.7.0
### Новое — AI Unlocker для всех нейросетей (Сайты + Приложения + IDE + CLI)
- **Прозрачный Layer-4 TLS SNI-роутер (`127.0.0.2:443`) без MITM и подмены сертификатов:**
  - Ловит трафик **десктопных приложений, IDE и CLI**, которые игнорируют системный PAC браузера — **Google Antigravity IDE, Gemini App, ChatGPT Desktop, Claude Desktop, Claude Code CLI, Cursor, VS Code GitHub Copilot, Windsurf, JetBrains AI, Python/Node SDK**.
  - **Незаметность (Zero-MITM):** SNI-роутер не расшифровывает TLS и не ставит самоподписанных сертификатов — сохраняется 100% нативный TLS/JA3-отпечаток, HTTP/2, gRPC и Certificate Pinning.
  - Работает через изолированный блок `# BEGIN NEBULA AI UNLOCKER` в `hosts` (не затрагивает пользовательские записи и блок Roblox CDN, автоматически удаляется при выключении, выходе или после аварийной перезагрузки ПК).
- **5 полных пакетов нейросетей (в дополнение к TikTok и Spotify):**
  - **Google Gemini, Antigravity, AI Studio, NotebookLM & Veo/Flow** (`gemini.google.com`, `aistudio.google.com`, `generativelanguage.googleapis.com`, `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `antigravity-pa.googleapis.com`, `aisandbox-pa.googleapis.com` и др.).
  - **ChatGPT, Sora, Codex & OpenAI** (веб + Desktop App + API).
  - **Claude, Claude Desktop & Claude Code CLI** (`claude.ai`, `api.anthropic.com` и др.).
  - **Cursor, GitHub Copilot, Windsurf, JetBrains AI, v0, Bolt, Lovable, Replit**.
  - **Grok, Perplexity, Midjourney, Suno, ElevenLabs, Runway, Kling, Luma, HeyGen, Poe, Character.AI, Mistral, OpenRouter, Groq, HuggingFace, CivitAI, Canva, Notion, DeepSeek**.
- **Двойная защита:** браузеры (включая Chrome/Edge с Secure DoH) идут через Windows PAC, а приложения/IDE/CLI — через SNI-роутер `127.0.0.2:443`. Игры, Discord, YouTube, Gmail, Поиск Google и банки всегда остаются 100% напрямую (`DIRECT`).
- **Проверка узлов напрямую до `gemini.google.com` + `www.tiktok.com`** с отбраковкой забаненных IP (`403 / 451 / 429`) и быстрыми пресетами в 1 клик (*Все нейросети + TikTok / Только нейросети / Только TikTok*).

## v3.6.0
### Новое — TikTok / Гео-обход (Split-Tunnel Proxy)
- **Третий независимый переключатель «TikTok / Гео-обход»** прямо на Главной странице, в боковом меню, верхней панели и системном трее — работает прямо в вашем **обычном браузере с уже авторизованным аккаунтом** (Chrome, Edge, Яндекс.Браузер, Opera, Brave, Firefox).
- **Точечная маршрутизация (Windows PAC Split-Tunnel):** через зарубежный узел идут **ТОЛЬКО** домены TikTok (и опционально ChatGPT / OpenAI / Claude / Spotify / Gemini / Canva / свои домены) — **игры, Discord, YouTube, Steam и банки остаются 100% напрямую (`DIRECT`) без потери пинга и скорости**. При выключении или выходе системный PAC Windows аккуратно возвращается в исходное состояние.
- **Встроенный авто-поиск живых зарубежных узлов (`GeoProxyHunter`):** за 2–5 секунд находит и проверяет реальным TLS 1.3 + HTTP запросом до `www.tiktok.com` быстрые нероссийские узлы (DE, NL, PL, FR, GB, US), ведёт живой пул с **автопереключением при сбое (failover)** и фоновым пополнением.
- **Поддержка своих прокси (`SOCKS5` с удалённым DNS `ATYP=0x03`, `HTTP`, `HTTPS` с авторизацией)** с приоритетом #1.
- **Режим «Турбо-CDN»** (опционально: API/рекомендации через прокси, тяжёлое видео напрямую), кнопка **«Открыть TikTok»**, кнопка **«Без RU-кук (Инкогнито)»** и DPI-пакет доменов `tiktok` в списках обхода.

## v3.5.1
### Что изменилось
- **Обновление без остановки обхода DPI и Discord:** теперь скачивание, проверка SHA-256 и распаковка обновления идут полностью в фоне — обход DPI, Telegram WS Proxy, игры и звонки в Discord продолжают работать без обрыва (и сам GitHub качается через активный обход).
- **Ускорение загрузки обновлений в 4 потока (HTTP Range):** вместо одного медленного потока апдейтер автоматически качает архив в 4 параллельных потока с живым прогресс-баром, процентами, скоростью (`МБ/с`) и кнопкой отмены.
- **Два режима установки во время игры или звонка:**
  - **«Перезапустить сейчас (~1 сек)»** — мгновенная подмена файлов (<1 сек через `Wait-Process`) и автоматическое восстановление обхода DPI и Telegram WS Proxy (`--autostart` / `--autostart-tg`).
  - **«Обновить при закрытии»** — не трогает текущую игру или звонок в Discord; обновление автоматически применится при выходе из Nebula.
- **Просмотр списка изменений прямо в окне обновления** и автоматическая публикация реального чейнджлога в каждый GitHub Release из `CHANGELOG.md`.

## v3.5.0
### Новое
- **Умный оркестратор расширен до 25 встроенных рецептов** (16 универсальных zero-overhead по умолчанию + 9 специализированных и резервных) и **22 готовых пресетов**.
- **5 новых пакетных техник обхода ТСПУ:**
  - `BadAckOnly` (точный `Seq = S` + ACK вне окна по RFC 5961 — без зависимости от TTL и Timestamps).
  - `HybridTsMd5` (двойное отравление `BadTimestamp` + `TCP Option 19 MD5Sig`).
  - `HybridBadAckAutoTtl` (точный `Seq = S` + `BadAck` + `AutoTTL`).
  - `FakeDisorder` (`Tail → Fake → Head` — вставка белого фейка между обратным хвостом и головой `ClientHello`).
  - `HostFakeDisorder` (обратная сегментация с вклейкой фейкового SNI внутрь домена).
- **Ротация 8 российских белых SNI** (`www.sferum.ru`, `max.ru`, `5ka.ru`, `yandex.ru`, `vk.com`, `ozon.ru`, `rutube.ru`, `www.google.com`).
- **Умная ортогональная ротация + 60 CDN-семейств:** при сбое оркестратор пропускает однотипные рецепты и сразу пробует другой метод отравления.
- **Быстрые пресеты кольца в 1 клик** во вкладке «Оркестратор»: `Компактный (6)`, `Универсальный (16)`, `Все быстрые (22)`, `Полный арсенал (25)`.

### Исправления
- Автоматическая миграция настроек (`ConfigSchemaVersion = 5`) добавляет новые универсальные рецепты без сброса пользовательских списков.
- Исправлена настройка сценария «Универсальный» и сбалансированного профиля оркестратора (отключён принудительный локальный RST).

## v3.4.0
### Исправления стабильности и скорости
- **Устранены падения скорости загрузки и подвисания интернета:** фильтрация payload перенесена в ядро `WinDivert64.sys`. В user-mode больше не попадают входящие HTTPS-загрузки (`0x17`), чистые ACK, игровой UDP и видеопотоки Discord RTP/SRTP/DTLS — нагрузка снижена с ~50 000 пак/с до ~20 пак/с.
- **Устранены случайные сбросы соединений:** отключён принудительный `SendResetOnSilentDrop` по умолчанию; при ретрансмите `ClientHello` движок бесшовно пробует следующий рецепт прямо внутри того же TCP-соединения.
- **Исправлены лишние рестарты драйвера:** `NebulaSentinelService` больше не перезапускает уже работающий WinDivert при случайных сетевых событиях Windows (DHCP / Wi-Fi / виртуальные адаптеры).
- Закрепление рецепта оркестратора теперь срабатывает сразу по валидному входящему `TLS ServerHello`.

## v3.3.0
### Telegram WS Proxy — ускорение медиа
- **Нативный HTTP/2 Media Accelerator (`CfH2MediaBridge`) на .NET 9:** загрузка фото, голосовых, кружочков, видео и файлов в Telegram переведена на мультиплексированный HTTP/2 (`POST https://kws{dc}.*/api`, до 8 потоков, 2 МБ окно) через Cloudflare для всех **DC1–DC5** — устранено зависание медиа на 0%.
- Для текстовых чатов включён **Domain Fronting первым** (`sprinthost.ru`, ~230 мс вместо 2200+ мс), убраны лишние таймауты на HTTP:80 при рабочем TLS:443.

## v3.2.0
### Резервный арсенал ТСПУ+
- Добавлены запасные техники на случай ужесточения ТСПУ: **3× / 4× Multi-Record TLS Split** (+10/+15 Б), **Hybrid AutoTTL + MD5Sig**, **MicroDisorder** (2–3 Б нарезка SNI), ротация нескольких белых SNI, обфускация HTTP-заголовка `hOsT:` и режим **Блокировать QUIC → мгновенный TCP**.
- Добавлены 3 резервных пресета в категорию «Резерв ТСПУ+».

## v3.1.1
### Исправления
- Исправлено медленное открытие сайтов и случайные «TLS завис» на Cloudflare/Discord: убран `SeqOverlap` (`Seq < ISN+1`, который отбрасывали домашние роутеры) с рецепта #1 по умолчанию — заменён на безопасный `Disorder`.
- Добавлена **Global Winner Memory** в оркестраторе (новые домены сразу стартуют с уже доказанного рабочего рецепта провайдера).
- Авто-фикс Roblox CDN (`tr.rbxcdn.com`) запускается автоматически при старте обхода.

## v3.1.0
### Новое и исправления
- **Стабильность демки и голоса Discord Go Live:** защита WebRTC DTLS и RTP/RTCP от мусорных фейков, `FastPassthrough`, расширенный буфер WinDivert (32 МБ) и удержание WebSocket-потоков до 60 минут.
- **Авто-фикс картинок, профилей и инвентаря Roblox без VPN (`tr.rbxcdn.com`):** автоматический обход пустого GeoDNS через `trak.rbxcdn.com` / `1.1.1.1` DoH с закреплением живого Akamai IP в изолированном блоке `hosts` + добавлены подсети Roblox AS22697 в `ipset-all.txt`.
