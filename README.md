# Nebula 2.0

Настольный клиент для обхода DPI-блокировок на Windows 10/11 на базе **Zapret 2 (`winws2.exe`)** с умным оркестратором **bol-van (`zapret-auto.lua / circular`)**, 32 встроенными пресетами, гибким тюнингом и центром управления DNS/DoH.

## Ключевые возможности

* **Умный оркестратор `bol-van/zapret2` (`circular`):**
  * Самообучающаяся ротация стратегий **индивидуально для каждого сайта (per-domain)** прямо в процессе работы без перезапуска `winws2.exe`.
  * Настраиваемое кольцо из 8 рецептов (порядок ↑/↓, включение/выключение), порог сбоев (`fails`), окно времени (`time`), порог ретрансмитов (`retrans`), быстрый локальный RST (`reset`), отдельный QUIC-оркестратор и живая лента переключений.
* **32 встроенных пресета + гибкий тюнинг:**
  * 8 фирменных пресетов Nebula (`Smart Circular`, `Smart Lite`, `Universal V14`, `Anti-TSPU без tcp_ts`, `Gaming Ultra`, `YouTube 4K Max`, `Discord All-in-One`, `Stealth Белые SNI РФ`) + все 24 стратегии Flowseal 2.0.0 + редактор своих пресетов.
  * Живой **Автоподбор (Benchmark)** по реальным TLS/HTTP-пробам.
  * Тонкая подмена Fake TLS SNI (13 блобов), Fake QUIC (12 блобов), интенсивность повторов (`×0.6 / ×1.0 / ×1.5`), режим QUIC (`QUIC v2 Upgrade / Стандарт / Выкл`), `--debug=1` и доп. флаги `winws2.exe`.
* **YouTube 4K WS + Игровой фильтр + Списки:**
  * Обход 16 КБ замедления YouTube (`wssize-compensate` / `wssize-retry`), игровой фильтр `1024-65535`, режимы IPSet (`Loaded / Any / None`) с онлайн-обновлением, 10 сервис-паков доменов и исключения банков/Госуслуг в один клик.
* **Центр управления DNS и `hosts`:**
  * Живой **тест скорости DNS (UDP:53 + DoH)** по 7 провайдерам (Cloudflare, Google, Quad9, AdGuard, OpenDNS, Comss, Control D) с определением самого быстрого.
  * Настройка IPv4 + IPv6 DNS на одном или всех адаптерах, **нативное шифрование Windows 11 DoH (`netsh dns add encryption`)**, произвольный DNS и безопасный редактор `hosts` в изолированном блоке `# BEGIN NEBULA` … `# END NEBULA`.
* **Диагностика и система:**
  * Пошаговый Доктор сайта (`DNS → TCP :443 → TLS → HTTP`), аудит системы (BFE, TCP Timestamps, DoH в браузерах, конфликтующие службы), системный трей, автозапуск, сброс WinDivert, 2 темы (`Nebula Obsidian` / `Graphite Minimal`).

## Сборка и запуск

```powershell
.\build.cmd
```

Готовый файл: `src\Nebula.App\bin\Release\net9.0-windows\Nebula.exe`.
Удаление системной интеграции: `uninstall.cmd` (от имени администратора).
