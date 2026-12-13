using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Nebula.Core.Models;
using Nebula.Core.SystemTools;

namespace Nebula.Core.Diagnostics;

/// <summary>Уровень диагностической проверки окружения.</summary>
public enum CheckSeverity
{
    Ok,
    Warning,
    Error
}

/// <summary>Одна строка отчёта аудита окружения Windows.</summary>
public sealed record EnvironmentCheckItem(
    string Id,
    string Title,
    CheckSeverity Severity,
    string Detail,
    string? FixHint = null);

/// <summary>
/// Проверяет готовность системы к работе Zapret 2: права администратора, целостность движка,
/// службу BFE, TCP Timestamps, конкурирующие обходы и встроенный DoH в браузерах.
/// </summary>
public sealed class EnvironmentAuditor
{
    private static readonly (string Name, string Folder)[] ChromiumBrowsers =
    [
        ("Chrome", @"Google\Chrome\User Data"),
        ("Edge", @"Microsoft\Edge\User Data"),
        ("Яндекс Браузер", @"Yandex\YandexBrowser\User Data"),
        ("Brave", @"BraveSoftware\Brave-Browser\User Data"),
        ("Vivaldi", @"Vivaldi\User Data"),
        ("Opera", @"Opera Software\Opera Stable")
    ];

    private readonly NebulaPaths _paths;

    public EnvironmentAuditor(NebulaPaths paths)
    {
        _paths = paths;
    }

    public async Task<IReadOnlyList<EnvironmentCheckItem>> RunFullAuditAsync(CancellationToken ct = default)
    {
        var items = new List<EnvironmentCheckItem>();

        // 1. Права администратора
        bool isAdmin = SystemToolsService.IsAdministrator();
        items.Add(isAdmin
            ? new("admin", "Права администратора", CheckSeverity.Ok, "Приложение запущено с повышенными правами.")
            : new("admin", "Права администратора", CheckSeverity.Error, "Нет прав администратора — драйвер WinDivert не сможет запуститься.", "Перезапустите Nebula от имени администратора."));

        // 2. Целостность движка Zapret 2
        var missing = new List<string>();
        if (!File.Exists(_paths.WinWs2Path)) missing.Add("winws2.exe");
        if (!File.Exists(_paths.CygwinPath)) missing.Add("cygwin1.dll");
        if (!File.Exists(_paths.WinDivertDllPath)) missing.Add("WinDivert.dll");
        if (!File.Exists(_paths.WinDivertSysPath)) missing.Add("WinDivert64.sys");
        if (!File.Exists(Path.Combine(_paths.LuaDir, "zapret-lib.lua"))) missing.Add("lua/zapret-lib.lua");

        items.Add(missing.Count == 0
            ? new("engine", "Файлы движка Zapret 2", CheckSeverity.Ok, "winws2.exe, WinDivert и Lua-модули на месте.")
            : new("engine", "Файлы движка Zapret 2", CheckSeverity.Error, $"Отсутствуют файлы: {string.Join(", ", missing)}", "Проверьте антивирус (карантин) и добавьте папку Nebula в исключения."));

        // 3. Base Filtering Engine (BFE)
        var bfe = await SystemToolsService.RunProcessAsync("sc.exe", ["query", "BFE"], ct).ConfigureAwait(false);
        bool bfeRunning = bfe.ExitCode == 0 && bfe.Output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase);
        items.Add(bfeRunning
            ? new("bfe", "Служба фильтрации Windows (BFE)", CheckSeverity.Ok, "Служба BFE активна — WinDivert сможет перехватывать пакеты.")
            : new("bfe", "Служба фильтрации Windows (BFE)", CheckSeverity.Error, "Служба BFE не запущена.", "Включите службу «Служба базовой фильтрации» (BFE) в services.msc."));

        // 4. TCP Timestamps
        bool ts = await SystemToolsService.IsTcpTimestampsEnabledAsync(ct).ConfigureAwait(false);
        items.Add(ts
            ? new("tcp-ts", "TCP Timestamps", CheckSeverity.Ok, "Включены — стратегии с tcp_ts (ALT11 и др.) работают корректно.")
            : new("tcp-ts", "TCP Timestamps", CheckSeverity.Warning, "Выключены — часть современных стратегий (ALT11) может не срабатывать.", "Нажмите «Включить TCP Timestamps»."));

        // 5. Конкурирующие службы обхода
        var conflicts = DetectConflictingServices();
        items.Add(conflicts.Count == 0
            ? new("conflicts", "Конфликтующие службы обхода", CheckSeverity.Ok, "Сторонних служб zapret / GoodbyeDPI не обнаружено.")
            : new("conflicts", "Конфликтующие службы обхода", CheckSeverity.Warning, $"Обнаружены службы: {string.Join(", ", conflicts)}", "Остановите сторонний обход, чтобы он не конфликтовал с Nebula."));

        // 6. Browser Secure DoH (только чтение поля dns_over_https)
        var dohBrowsers = DetectBrowserSecureDoh();
        items.Add(dohBrowsers.Count == 0
            ? new("browser-doh", "Шифрованный DNS в браузерах", CheckSeverity.Ok, "Принудительный DoH в браузерах не мешает системному резолверу.")
            : new("browser-doh", "Шифрованный DNS в браузерах", CheckSeverity.Warning, $"Включён свой DoH в: {string.Join(", ", dohBrowsers)}", "Если сайты с пинами hosts не открываются, переведите DNS браузера в «Автоматически»."));

        // 7. Автозапуск
        bool autostart = await SystemToolsService.IsAutostartEnabledAsync(ct).ConfigureAwait(false);
        items.Add(new("autostart", "Автозапуск Windows", CheckSeverity.Ok, autostart ? "Настроен через Планировщик задач." : "Отключён (по желанию включается на вкладке «Обзор» или «Система»)."));

        return items;
    }

    public static IReadOnlyList<string> DetectConflictingServices()
    {
        var found = new List<string>();
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services is null)
                return found;

            foreach (var name in services.GetSubKeyNames())
            {
                if (name.Equals("zapret", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("GoodbyeDPI", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("NetZapret", StringComparison.OrdinalIgnoreCase))
                {
                    found.Add(name);
                }
            }
        }
        catch
        {
            // Реестр может быть ограничен правами
        }

        return found;
    }

    public static IReadOnlyList<string> DetectBrowserSecureDoh()
    {
        var found = new List<string>();
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        foreach (var (name, folder) in ChromiumBrowsers)
        {
            var candidates = new[]
            {
                Path.Combine(local, folder, "Local State"),
                Path.Combine(roaming, folder, "Local State")
            };

            var file = candidates.FirstOrDefault(File.Exists);
            if (file is null)
                continue;

            var content = SafeReadText(file);
            if (ParseChromiumSecureDoh(content))
                found.Add(name);
        }

        var ffProfiles = Path.Combine(roaming, @"Mozilla\Firefox\Profiles");
        if (Directory.Exists(ffProfiles))
        {
            foreach (var dir in Directory.EnumerateDirectories(ffProfiles))
            {
                var prefs = Path.Combine(dir, "prefs.js");
                if (File.Exists(prefs) && ParseFirefoxTrrEnabled(SafeReadText(prefs)))
                {
                    found.Add("Firefox");
                    break;
                }
            }
        }

        return found;
    }

    /// <summary>Проверяет только поле dns_over_https.mode == "secure" в Chromium Local State.</summary>
    public static bool ParseChromiumSecureDoh(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return false;

        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.TryGetProperty("dns_over_https", out var doh)
                && doh.TryGetProperty("mode", out var mode)
                && string.Equals(mode.GetString(), "secure", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public static bool ParseFirefoxTrrEnabled(string? prefsJs)
    {
        if (string.IsNullOrWhiteSpace(prefsJs))
            return false;

        var m = Regex.Match(prefsJs, @"user_pref\(""network\.trr\.mode"",\s*(\d+)\)");
        return m.Success && m.Groups[1].Value is "2" or "3";
    }

    private static string? SafeReadText(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var sr = new StreamReader(fs);
            return sr.ReadToEnd();
        }
        catch
        {
            return null;
        }
    }
}
