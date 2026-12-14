# Сторонние компоненты Nebula

Nebula запускает движок обхода DPI (`winws2.exe`) как отдельный дочерний процесс и использует следующие открытые проекты:

1. **Zapret 2 (`winws2.exe`, `zapret-lib.lua`, `zapret-antidpi.lua`)**
   * Автор: bol-van (`https://github.com/bol-van/zapret2`)
   * Лицензия: MIT
2. **zapret-discord-youtube 2.0.0** (стратегии `engine/strategies/*.bat`, Lua-модули `blobs.lua`, `quic-upgrade.lua`, `wssize-compensate.lua`, `wssize-retry.lua`, образцы пакетов `engine/bin/*.bin`, списки доменов и `ipset-all.txt`)
   * Автор: Flowseal (`https://github.com/Flowseal/zapret-discord-youtube`)
   * Лицензия: MIT (текст лицензии: `docs/licenses/flowseal-zapret-MIT.txt`)
3. **WinDivert (`WinDivert.dll`, `WinDivert64.sys`)**
   * Автор: basil00 (`https://github.com/basil00/WinDivert`)
   * Лицензия: LGPLv3 / GPLv2
4. **Протокол и архитектурное вдохновение**
   * `Flowseal/tg-ws-proxy` (MIT) — протокол и логика маршрутизации локального MTProto → WebSocket прокси для Telegram (реализован в Nebula нативно на C# / .NET 9).
   * `RixyPow/netzapret` (MIT) — идеи безопасной работы с Windows Job Object, диагностики DoH браузеров, изоляции блока `hosts` и аккуратной передачи путей в Defender.
