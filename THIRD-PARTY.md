# Сторонние компоненты Nebula

Весь движок обхода DPI (**Nebula Packet Engine**), адаптивный оркестратор, генератор Fake TLS 1.3 / QUIC пакетов, парсер протоколов, индексы доменов/CIDR, Telegram WS Proxy, генератор QR-кодов и настольный интерфейс написаны с нуля на **C# (.NET 9)** и распространяются под лицензией **MIT**.

Для низкоуровневого перехвата сетевых пакетов в ядре Windows 10/11 используется единственный сторонний системный драйвер:

1. **WinDivert 2.2 (`WinDivert.dll`, `WinDivert64.sys`)**
   * Автор: basil00 (`https://github.com/basil00/WinDivert`)
   * Лицензия: LGPLv3 / GPLv2
   * Назначение: официальный WHQL-подписанный Microsoft драйвер перехвата пакетов Windows (требуется политикой Driver Signature Enforcement Windows 10/11).
