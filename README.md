# Nebula v3.0

Полностью собственный высокопроизводительный клиент обхода DPI для Windows 10/11 на **нативном пакетном движке Nebula Core (.NET 9)** — без `winws2.exe`, без `cygwin1.dll`, без Lua и сторонних `.bat`/`.bin` файлов. Единственный внешний системный компонент — официальный WHQL-подписанный драйвер перехвата пакетов Windows **WinDivert 2.2**.

## Скачать

Готовую портативную сборку (`.NET` устанавливать не нужно) можно скачать на странице **[Релизов](https://github.com/gamma228/nebula-zapret/releases/latest)** — распакуйте весь архив целиком в локальную папку (например, `C:\Nebula`) и запустите `Nebula.exe`.

Все релизы собираются прозрачно в **GitHub Actions CI** напрямую из исходного кода репозитория с публикацией SHA-256 и встроенным автообновлением.

---

## Архитектура и возможности Nebula Core v3.0

* **100% нативный пакетный движок на C# (.NET 9):**
  * Прямой zero-allocation цикл поверх `WinDivert 2.2` (16 МБ буфер ядра) внутри одного процесса `Nebula.exe` — запуск за ~50 мс, минимальное потребление RAM/CPU.
  * **Динамический генератор Fake TLS 1.3 и QUIC Initial в памяти** — формирует валидный TLS ClientHello с любым белым SNI (`www.sferum.ru`, `max.ru`, `4pda.to`, `www.google.com`, `steamstatic.com`, `5ka.ru` или своим доменом), GREASE, рандомным SessionID и X25519 KeyShare.
  * **Полный набор техник обхода ТСПУ РФ:** `MultiSplit`, `Disorder` (обратная сегментация), `SeqOverlap`, `HostFakeSplit`, отравление фейков (`BadTimestamp`, `BadSeqAck`, `AutoTTL`, `LowTTL`, `BadChecksum`), **YouTube 4K Window Clamp** (обход 16 КБ троттлинга), нативная дешифровка **QUIC Initial (RFC 9001 HKDF + AES-128-GCM)**, **QUIC v2 Patch + UDP Padding**, **Discord Voice / STUN** и **GameFilter TCP/UDP**.
  * **Сверхбыстрый поиск целей:** суффиксное дерево `DomainSuffixTrie` ($O(\text{len})$) + бинарный индекс `Ipv4RangeIndex` по 33 000+ подсетям за ~50 наносекунд (строгое разделение Domain и IP профилей по логическому ИЛИ).
* **Встроенный адаптивный оркестратор Nebula:**
  * Работает прямо в памяти пакетного цикла: ловит входящие TCP RST, ретрансмиты ClientHello (тихий дроп ТСПУ) и HTTP-редиректы провайдера за микросекунды, отправляет локальный RST для мгновенного переподключения браузера и закрепляет победивший рецепт по каждому из **42 CDN-семейств** (YouTube, Discord, SoundCloud, Roblox, VRChat, Twitch, Cloudflare, Fastly и др.).
* **Встроенный Telegram WS Proxy (второй независимый переключатель) + QR-код:**
  * Нативный MTProto → WebSocket прокси на .NET 9 (AES-256-CTR), работает отдельно или вместе с Nebula Core (не требует прав администратора).
  * Подключение в 1 клик (`tg://proxy`), **живой QR-код** прямо в окне для подключения телефона по Wi-Fi (с автонастройкой Windows Firewall), **Радар DC1–DC5**, Domain Fronting и CF Fallback.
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
