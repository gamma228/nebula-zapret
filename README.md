# Nebula v3.8

Полностью собственный высокопроизводительный клиент обхода DPI для Windows 10/11 на **нативном пакетном движке Nebula Core (.NET 9)** — без `winws2.exe`, без `cygwin1.dll`, без Lua и сторонних `.bat`/`.bin` файлов. Единственный внешний системный компонент — официальный WHQL-подписанный драйвер перехвата пакетов Windows **WinDivert 2.2**.

## Скачать

Готовую портативную сборку (`.NET` устанавливать не нужно) можно скачать на странице **[Релизов](https://github.com/gamma228/nebula-zapret/releases/latest)** — распакуйте весь архив целиком в локальную папку (например, `C:\Nebula`) и запустите `Nebula.exe`.

Все релизы собираются прозрачно в **GitHub Actions CI** напрямую из исходного кода репозитория с публикацией SHA-256 и встроенным автообновлением.

---

## Архитектура и возможности Nebula Core v3.8

* **100% нативный пакетный движок на C# (.NET 9):**
  * **Zero-Overhead Kernel Filter (`WinDivert 2.2`):** ядро Windows перехватывает **только handshake-пакеты** (`SYN/FIN/RST`, `TLS ClientHello/ServerHello`, `HTTP`, `QUIC Initial`, `STUN`, `Discord Discovery`) — **100% трафика загрузок (HTTPS `0x17`), голосовых/видеопотоков Discord (RTP/SRTP/DTLS) и игрового UDP вообще не покидает ядро Windows!** Снижение нагрузки с ~50 000 пак/с до ~20 пак/с и сохранение 100% гигабитной скорости и стабильности сети.
  * **Бесшовное самолечение на ретрансмитах:** при тихом дропе `ClientHello` движок автоматически пробует следующий ортогональный рецепт прямо внутри того же TCP-соединения — без искусственного сброса сокетов (RST).
  * **Динамический генератор Fake TLS 1.3 и QUIC Initial в памяти** — формирует валидный TLS ClientHello с любым белым SNI (`www.sferum.ru`, `max.ru`, `yandex.ru`, `vk.com`, `ozon.ru`, `rutube.ru`, `5ka.ru`, `4pda.to`, `www.google.com`, `steamstatic.com` или своим доменом), GREASE, рандомным SessionID и X25519 KeyShare.
  * **Полный арсенал обхода ТСПУ РФ (+ резерв ТСПУ+):** `MultiSplit`, `Disorder`, **`FakeDisorder` (`Tail → Fake → Head`)**, `MicroDisorder` (2–3 Б обратная нарезка SNI), `HostFakeSplit`, **`HostFakeDisorder` (обратная инъекция фейкового SNI)**, `Multi-Record TLS Split` (2, 3 или 4 валидные TLS-записи с точным `Seq/Ack/SACK`), `Deep SeqOverlap` (661 Б), HTTP `hOsT:` обфускация, **10 методов отравления фейков** (**`BadAckOnly`** с точным `Seq=S`, **`Hybrid TS+MD5Sig`**, **`Hybrid BadAck+AutoTTL`**, **`Hybrid AutoTTL+MD5Sig`**, **`TCP MD5Sig` RFC 2385**, ротация **8 российских белых SNI** в одной пачке, `BadTimestamp` с проверкой `SYN-ACK`, `BadSeqAck`, `AutoTTL`, `LowTTL`, `BadChecksum`), **YouTube 4K Window Clamp**, **QUIC v2 / Block→TCP**, защита **Discord Voice / Go Live WebRTC** и **GameFilter TCP/UDP**.
  * **Сверхбыстрый поиск целей:** суффиксное дерево `DomainSuffixTrie` ($O(\text{len})$) + бинарный индекс `Ipv4RangeIndex` по 33 000+ подсетям (включая Roblox AS22697) за ~50 наносекунд (строгое разделение Domain и IP профилей по логическому ИЛИ).
* **Встроенный адаптивный оркестратор Nebula (25 рецептов + Ортогональная ротация + 60 CDN-семейств):**
  * **25 встроенных рецептов** (16 универсальных zero-overhead по умолчанию, быстрые переключения колец в 1 клик: *Компактный 6 / Универсальный 16 / Все быстрые 22 / Полный арсенал 25*) и **22 готовых пресета**.
  * **Умная ортогональная ротация + Global Winner Memory:** при сбое оркестратор пропускает однотипные варианты и сразу пробует рецепт с другим способом отравления, закрепляет победивший рецепт по **TLS ServerHello** для каждого из **60 CDN-семейств** и сразу стартует новые домены с уже найденного лучшего рецепта провайдера.
* **Авто-фикс Roblox CDN без VPN (`tr.rbxcdn.com`):**
  * Автоматически обходит пустой ответ GeoDNS Roblox в РФ: динамически находит самый быстрый живой Akamai IP (через `trak.rbxcdn.com` / `1.1.1.1` DoH), проверяет реальное TLS-рукопожатие и закрепляет его в изолированном блоке `# BEGIN NEBULA` файла `hosts` — картинки, аватары, профили и инвентарь грузятся напрямую без VPN.
* **Встроенный AI Unlocker, TikTok и Гео-обход софта (13 пакетов — PAC + Zero-MITM SNI-роутер `127.0.0.2:443`):**
  * Разблокирует почти все нейросети (**Google Gemini, Antigravity IDE, AI Studio, NotebookLM, ChatGPT + Desktop App, Claude + Desktop/CLI, Cursor, GitHub Copilot, Windsurf, Grok, Perplexity, Midjourney, Suno, ElevenLabs, Runway**), **TikTok**, **дизайн и работу** (`Figma, Canva, Miro, Adobe, Notion, DeepL, Grammarly`), **игры и лаунчеры** (`Supercell / Brawl Stars, Epic Games, EA, Ubisoft, NexusMods, CurseForge, Modrinth`), **драйверы и разработку** (`Docker Hub, JetBrains, Intel, NVIDIA, AMD, VMware, LinkedIn, Coursera`), **медиа, соцсети и связь** (`Spotify, Netflix, Crunchyroll, Instagram, X, Slack, Zoom, Signal`) — одновременно в браузере и в десктопных приложениях / IDE / CLI без MITM-сертификатов.
  * **Игры (трафик матчей), Discord, YouTube, Gmail, Поиск Google и банки остаются 100% напрямую (`DIRECT`) без VPN.**
  * Плюс **18 DPI-пакетов** в разделе «Домены и списки» и **78 CDN-семейств** в Умном оркестраторе для 100% скорости напрямую через WinDivert.
* **Встроенный Telegram WS + HTTP/2 Media Proxy (второй независимый переключатель) + QR-код:**
  * Нативный MTProto → WebSocket + **HTTP/2 Media Accelerator** на .NET 9 (`POST https://kws{dc}.*/api`, до 8 параллельных потоков, 2 МБ HTTP/2 окно) — фото, голосовые, кружочки, видео и файлы грузятся на полной скорости через Cloudflare на всех **DC1–DC5** без зависаний на 0%.
  * **Domain Fronting первым** для мгновенных чатов (~230 мс), подключение в 1 клик (`tg://proxy`), **живой QR-код** прямо в окне для подключения телефона по Wi-Fi (с автонастройкой Windows Firewall), **Радар DC1–DC5** и CF Fallback.
* **Радар доменов (SNI + DNS Sniffer):** 12-секундный перехват новых CDN-доменов любой игры или сайта с добавлением в обход в 1 клик.
* **Мастер «Настроить за 1 клик» + Автообновление (SHA-256) + Код профиля (`NEBULA1:...`):** настройка `TCP Timestamps`, Defender, DNS-кэша и проверка сервисов одной кнопкой, обновление прямо из GitHub и обмен конфигом с друзьями.
* **Центр DNS и `hosts` + Nebula Sentinel:** тест скорости 7 DNS-провайдеров (UDP:53 + DoH), Windows 11 Native DoH, безопасный редактор `hosts` и автовосстановление после сна Windows и смены сети.

---

## Сборка из исходников

Требуется [.NET 9 SDK](https://dotnet.microsoft.com/) (Windows 10/11):

```powershell
.\build.cmd
```

Готовый исполняемый файл появится в `dist\Nebula\Nebula.exe`.

## Лицензия

Весь код **Nebula** распространяется под лицензией **MIT** ([LICENSE](LICENSE)). Сведения о драйвере `WinDivert` приведены в [THIRD-PARTY.md](THIRD-PARTY.md).
