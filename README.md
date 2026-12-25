# Nebula v3.4

Полностью собственный высокопроизводительный клиент обхода DPI для Windows 10/11 на **нативном пакетном движке Nebula Core (.NET 9)** — без `winws2.exe`, без `cygwin1.dll`, без Lua и сторонних `.bat`/`.bin` файлов. Единственный внешний системный компонент — официальный WHQL-подписанный драйвер перехвата пакетов Windows **WinDivert 2.2**.

## Скачать

Готовую портативную сборку (`.NET` устанавливать не нужно) можно скачать на странице **[Релизов](https://github.com/gamma228/nebula-zapret/releases/latest)** — распакуйте весь архив целиком в локальную папку (например, `C:\Nebula`) и запустите `Nebula.exe`.

Все релизы собираются прозрачно в **GitHub Actions CI** напрямую из исходного кода репозитория с публикацией SHA-256 и встроенным автообновлением.

---

## Архитектура и возможности Nebula Core v3.4

* **100% нативный пакетный движок на C# (.NET 9):**
  * **Zero-Overhead Kernel Filter (`WinDivert 2.2`):** ядро Windows перехватывает **только handshake-пакеты** (`SYN/FIN/RST`, `TLS ClientHello/ServerHello`, `HTTP`, `QUIC Initial`, `STUN`, `Discord Discovery`) — **100% трафика загрузок (HTTPS `0x17`), голосовых/видеопотоков Discord (RTP/SRTP/DTLS) и игрового UDP вообще не покидает ядро Windows!** Снижение нагрузки с ~50 000 пак/с до ~20 пак/с и сохранение 100% гигабитной скорости и стабильности сети.
  * **Бесшовное самолечение на ретрансмитах:** при тихом дропе `ClientHello` движок автоматически пробует следующий рецепт прямо внутри того же TCP-соединения — без искусственного сброса сокетов (RST).
  * **Динамический генератор Fake TLS 1.3 и QUIC Initial в памяти** — формирует валидный TLS ClientHello с любым белым SNI (`www.sferum.ru`, `max.ru`, `4pda.to`, `www.google.com`, `steamstatic.com`, `5ka.ru` или своим доменом), GREASE, рандомным SessionID и X25519 KeyShare.
  * **Полный набор техник обхода ТСПУ РФ (+ резерв ТСПУ+):** `MultiSplit`, `Disorder`, `MicroDisorder` (нарезка SNI по 2–3 байта в обратном порядке), `Multi-Record TLS Split` (разрез `ClientHello` на **2, 3 или 4** валидные TLS-записи с точным пересчётом `Seq/Ack/SACK`), `Deep SeqOverlap` (до 661 Б), `HostFakeSplit`, HTTP `hOsT:` обфускация, отравление фейков (**`TCP MD5Sig` RFC 2385**, **`Hybrid AutoTTL+MD5Sig`**, ротация **4 белых SNI** в одной пачке, `BadTimestamp` с проверкой `SYN-ACK`, `BadSeqAck`, `AutoTTL`, `LowTTL`, `BadChecksum`), **YouTube 4K Window Clamp**, нативная дешифровка **QUIC Initial (RFC 9001)**, **QUIC v2 Patch + Блок QUIC → мгновенный TCP**, защита **Discord Voice / Go Live WebRTC (DTLS/RTP/RTCP)** и **GameFilter TCP/UDP**.
  * **Сверхбыстрый поиск целей:** суффиксное дерево `DomainSuffixTrie` ($O(\text{len})$) + бинарный индекс `Ipv4RangeIndex` по 33 000+ подсетям (включая Roblox AS22697) за ~50 наносекунд (строгое разделение Domain и IP профилей по логическому ИЛИ).
* **Встроенный адаптивный оркестратор Nebula (с Global Winner Memory):**
  * Работает прямо в памяти пакетного цикла: ловит входящие TCP RST, TLS Fatal Alert, ретрансмиты ClientHello (тихий дроп ТСПУ) и HTTP-редиректы провайдера, закрепляет победивший рецепт по **TLS ServerHello** для каждого из **42 CDN-семейств** и сразу стартует новые домены с уже найденного лучшего рецепта провайдера.
* **Авто-фикс Roblox CDN без VPN (`tr.rbxcdn.com`):**
  * Автоматически обходит пустой ответ GeoDNS Roblox в РФ: динамически находит самый быстрый живой Akamai IP (через `trak.rbxcdn.com` / `1.1.1.1` DoH), проверяет реальное TLS-рукопожатие и закрепляет его в изолированном блоке `# BEGIN NEBULA` файла `hosts` — картинки, аватары, профили и инвентарь грузятся напрямую без VPN.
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
