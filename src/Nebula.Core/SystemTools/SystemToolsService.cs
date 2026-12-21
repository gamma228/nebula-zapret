using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;

namespace Nebula.Core.SystemTools;

/// <summary>Профиль быстрого DNS для сетевых адаптеров.</summary>
public sealed record DnsPreset(string Id, string Name, string Primary, string Secondary, string Description);

/// <summary>Активный сетевой адаптер Windows.</summary>
public sealed record NetworkAdapterInfo(int InterfaceIndex, string Name, string Description, string CurrentDns)
{
    public override string ToString() => Name;
}

/// <summary>Запись пина в файле hosts, управляемая Nebula.</summary>
public sealed record HostPinEntry(string Ip, string Domain, string? Comment = null);

/// <summary>
/// Системные инструменты Windows: права администратора, TCP Timestamps, автозапуск,
/// быстрое переключение DNS, безопасный редактор hosts, сброс WinDivert и исключение Defender.
/// </summary>
public static class SystemToolsService
{
    public const string AutostartTaskName = "NebulaDPI";
    public const string HostsBeginMarker = "# BEGIN NEBULA";
    public const string HostsEndMarker = "# END NEBULA";

    public static IReadOnlyList<DnsPreset> DnsPresets { get; } =
    [
        new("cloudflare", "Cloudflare", "1.1.1.1", "1.0.0.1", "Быстрый публичный DNS без фильтрации"),
        new("google", "Google", "8.8.8.8", "8.8.4.4", "Стабильный публичный DNS Google"),
        new("quad9", "Quad9", "9.9.9.9", "149.112.112.112", "DNS с защитой от фишинга и вредоносных доменов"),
        new("adguard", "AdGuard DNS", "94.140.14.14", "94.140.15.15", "Блокировка рекламы и трекеров на уровне DNS"),
        new("dhcp", "Авто (провайдер)", "", "", "Сбросить ручной DNS и получать адрес от роутера/DHCP")
    ];

    public static string SystemHostsPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");

    public static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool TryRelaunchElevated(string[]? extraArgs = null)
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
                return false;

            var psi = new ProcessStartInfo
            {
                FileName = exe,
                UseShellExecute = true,
                Verb = "runas"
            };

            if (extraArgs is { Length: > 0 })
                psi.Arguments = string.Join(' ', extraArgs.Select(a => a.Contains(' ') ? $"\"{a}\"" : a));

            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static async Task<(bool Enabled, bool Changed)> EnsureTcpTimestampsEnabledAsync(CancellationToken ct = default)
    {
        var check = await RunProcessAsync("netsh.exe", ["interface", "tcp", "show", "global"], ct).ConfigureAwait(false);
        if (check.ExitCode == 0 && check.Output.Contains("timestamps", StringComparison.OrdinalIgnoreCase)
            && check.Output.Contains("enabled", StringComparison.OrdinalIgnoreCase))
        {
            // Проверяем именно строку с timestamps
            foreach (var line in check.Output.Split('\n'))
            {
                if (line.Contains("timestamp", StringComparison.OrdinalIgnoreCase)
                    && line.Contains("enabled", StringComparison.OrdinalIgnoreCase))
                {
                    return (true, false);
                }
            }
        }

        if (!IsAdministrator())
            return (false, false);

        var set = await RunProcessAsync("netsh.exe", ["interface", "tcp", "set", "global", "timestamps=enabled"], ct).ConfigureAwait(false);
        return (set.ExitCode == 0, set.ExitCode == 0);
    }

    public static async Task<bool> IsTcpTimestampsEnabledAsync(CancellationToken ct = default)
    {
        var check = await RunProcessAsync("netsh.exe", ["interface", "tcp", "show", "global"], ct).ConfigureAwait(false);
        if (check.ExitCode != 0)
            return false;

        foreach (var line in check.Output.Split('\n'))
        {
            if (line.Contains("timestamp", StringComparison.OrdinalIgnoreCase)
                && (line.Contains("enabled", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("включено", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    public static async Task<bool> IsAutostartEnabledAsync(CancellationToken ct = default)
    {
        var res = await RunProcessAsync("schtasks.exe", ["/query", "/tn", AutostartTaskName], ct).ConfigureAwait(false);
        return res.ExitCode == 0;
    }

    public static async Task<(bool Ok, string Message)> SetAutostartAsync(bool enable, string executablePath, CancellationToken ct = default)
    {
        if (!IsAdministrator())
            return (false, "Для настройки автозапуска с правами администратора запустите Nebula от имени администратора.");

        if (!enable)
        {
            var del = await RunProcessAsync("schtasks.exe", ["/delete", "/tn", AutostartTaskName, "/f"], ct).ConfigureAwait(false);
            return del.ExitCode == 0
                ? (true, "Автозапуск отключён.")
                : (true, "Задача автозапуска уже удалена.");
        }

        var workingDir = Path.GetDirectoryName(executablePath) ?? AppContext.BaseDirectory;
        var xml = BuildAutostartTaskXml(executablePath, workingDir);
        var tempXml = Path.Combine(Path.GetTempPath(), $"nebula-task-{Guid.NewGuid():N}.xml");

        try
        {
            await File.WriteAllTextAsync(tempXml, xml, Encoding.Unicode, ct).ConfigureAwait(false);
            var create = await RunProcessAsync("schtasks.exe", ["/create", "/tn", AutostartTaskName, "/xml", tempXml, "/f"], ct).ConfigureAwait(false);
            return create.ExitCode == 0
                ? (true, "Автозапуск включён (Планировщик задач Windows, с правами администратора).")
                : (false, $"Не удалось создать задачу автозапуска: {FirstLine(create.Output)}");
        }
        finally
        {
            try { File.Delete(tempXml); } catch { }
        }
    }

    public static string BuildAutostartTaskXml(string executablePath, string workingDirectory)
    {
        var ns = XNamespace.Get("http://schemas.microsoft.com/windows/2004/02/mit/task");
        var doc = new XDocument(
            new XDeclaration("1.0", "UTF-16", null),
            new XElement(ns + "Task",
                new XAttribute("version", "1.2"),
                new XElement(ns + "RegistrationInfo",
                    new XElement(ns + "Description", "Nebula DPI bypass launcher")),
                new XElement(ns + "Triggers",
                    new XElement(ns + "LogonTrigger",
                        new XElement(ns + "Enabled", "true"),
                        new XElement(ns + "Delay", "PT5S"))),
                new XElement(ns + "Principals",
                    new XElement(ns + "Principal",
                        new XAttribute("id", "Author"),
                        new XElement(ns + "LogonType", "InteractiveToken"),
                        new XElement(ns + "RunLevel", "HighestAvailable"))),
                new XElement(ns + "Settings",
                    new XElement(ns + "MultipleInstancesPolicy", "IgnoreNew"),
                    new XElement(ns + "DisallowStartIfOnBatteries", "false"),
                    new XElement(ns + "StopIfGoingOnBatteries", "false"),
                    new XElement(ns + "ExecutionTimeLimit", "PT0S"),
                    new XElement(ns + "Enabled", "true")),
                new XElement(ns + "Actions",
                    new XAttribute("Context", "Author"),
                    new XElement(ns + "Exec",
                        new XElement(ns + "Command", executablePath),
                        new XElement(ns + "Arguments", "--minimized --autostart"),
                        new XElement(ns + "WorkingDirectory", workingDirectory)))));
        return doc.ToString();
    }

    /// <summary>Возвращает активные физические сетевые адаптеры (Ethernet / Wi-Fi).</summary>
    public static IReadOnlyList<NetworkAdapterInfo> GetActiveNetworkAdapters()
    {
        var list = new List<NetworkAdapterInfo>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
                continue;

            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                continue;

            if (nic.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
                || nic.Description.Contains("Wintun", StringComparison.OrdinalIgnoreCase)
                || nic.Description.Contains("Meta Tunnel", StringComparison.OrdinalIgnoreCase)
                || nic.Description.Contains("WireGuard", StringComparison.OrdinalIgnoreCase)
                || nic.Description.Contains("TAP-", StringComparison.OrdinalIgnoreCase)
                || nic.Description.Contains("Loopback", StringComparison.OrdinalIgnoreCase)
                || nic.Name.Contains("mihomo", StringComparison.OrdinalIgnoreCase)
                || nic.Name.Contains("sing-box", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                var props = nic.GetIPProperties();
                var v4 = props.GetIPv4Properties();
                if (v4 is null)
                    continue;

                var dns = props.DnsAddresses
                    .Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    .Select(a => a.ToString())
                    .ToList();

                list.Add(new NetworkAdapterInfo(
                    v4.Index,
                    nic.Name,
                    nic.Description,
                    dns.Count == 0 ? "Авто (DHCP)" : string.Join(", ", dns)));
            }
            catch
            {
                // Пропускаем адаптеры без IPv4
            }
        }

        return list;
    }

    public static async Task<(bool Ok, string Message)> ApplyDnsPresetAsync(
        NetworkAdapterInfo adapter,
        DnsPreset preset,
        CancellationToken ct = default)
    {
        if (!IsAdministrator())
            return (false, "Для смены DNS на адаптере нужны права администратора.");

        var idx = adapter.InterfaceIndex.ToString();

        if (string.IsNullOrWhiteSpace(preset.Primary))
        {
            var r = await RunProcessAsync("netsh.exe", ["interface", "ipv4", "set", "dnsservers", $"name={idx}", "source=dhcp"], ct).ConfigureAwait(false);
            await FlushDnsAsync(ct).ConfigureAwait(false);
            return r.ExitCode == 0
                ? (true, $"DNS для «{adapter.Name}» сброшен на автоматический (DHCP).")
                : (false, $"netsh вернул ошибку: {FirstLine(r.Output)}");
        }

        var r1 = await RunProcessAsync("netsh.exe", ["interface", "ipv4", "set", "dnsservers", $"name={idx}", "source=static", $"address={preset.Primary}", "validate=no"], ct).ConfigureAwait(false);
        if (r1.ExitCode != 0)
            return (false, $"Не удалось задать основной DNS: {FirstLine(r1.Output)}");

        if (!string.IsNullOrWhiteSpace(preset.Secondary))
        {
            await RunProcessAsync("netsh.exe", ["interface", "ipv4", "add", "dnsservers", $"name={idx}", $"address={preset.Secondary}", "index=2", "validate=no"], ct).ConfigureAwait(false);
        }

        await FlushDnsAsync(ct).ConfigureAwait(false);
        return (true, $"На «{adapter.Name}» установлен {preset.Name} ({preset.Primary}, {preset.Secondary}).");
    }

    public static async Task<(bool Ok, string Message)> FlushDnsAsync(CancellationToken ct = default)
    {
        var r = await RunProcessAsync("ipconfig.exe", ["/flushdns"], ct).ConfigureAwait(false);
        return r.ExitCode == 0 ? (true, "Кэш DNS очищен.") : (false, FirstLine(r.Output));
    }

    /// <summary>Читает записи только из управляемого блока # BEGIN NEBULA … # END NEBULA.</summary>
    public static IReadOnlyList<HostPinEntry> ReadManagedHostsPins(string? hostsFilePath = null)
    {
        var path = hostsFilePath ?? SystemHostsPath;
        if (!File.Exists(path))
            return [];

        var result = new List<HostPinEntry>();
        bool inside = false;
        foreach (var raw in File.ReadAllLines(path, Encoding.UTF8))
        {
            var trimmed = raw.Trim();
            if (trimmed == HostsBeginMarker) { inside = true; continue; }
            if (trimmed == HostsEndMarker) { inside = false; continue; }
            if (!inside || string.IsNullOrWhiteSpace(trimmed) || trimmed.StartsWith('#'))
                continue;

            string? comment = null;
            int hash = trimmed.IndexOf('#');
            if (hash >= 0)
            {
                comment = trimmed[(hash + 1)..].Trim();
                trimmed = trimmed[..hash].Trim();
            }

            var parts = trimmed.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
                result.Add(new HostPinEntry(parts[0], parts[1], comment));
        }

        return result;
    }

    /// <summary>Безопасно обновляет только блок Nebula в файле hosts с автоматическим бэкапом.</summary>
    public static (bool Ok, string Message) SaveManagedHostsPins(IEnumerable<HostPinEntry> pins, string? hostsFilePath = null)
    {
        var path = hostsFilePath ?? SystemHostsPath;
        if (hostsFilePath is null && !IsAdministrator())
            return (false, "Для изменения файла hosts нужны права администратора.");

        try
        {
            var existingLines = File.Exists(path)
                ? File.ReadAllLines(path, Encoding.UTF8).ToList()
                : new List<string>();

            if (File.Exists(path))
            {
                var backup = path + ".nebula.bak";
                if (!File.Exists(backup))
                    File.Copy(path, backup, overwrite: false);
            }

            var updated = ReplaceManagedHostsBlock(existingLines, pins);
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            File.WriteAllText(path, updated, new UTF8Encoding(false));
            return (true, "Файл hosts обновлён (чужие записи не затронуты).");
        }
        catch (Exception ex)
        {
            return (false, $"Не удалось обновить hosts: {ex.GetBaseException().Message}");
        }
    }

    public static string ReplaceManagedHostsBlock(IReadOnlyList<string> existingLines, IEnumerable<HostPinEntry> pins)
    {
        var kept = new List<string>();
        bool inside = false;

        foreach (var line in existingLines)
        {
            var trimmed = line.Trim();
            if (trimmed == HostsBeginMarker) { inside = true; continue; }
            if (trimmed == HostsEndMarker) { inside = false; continue; }
            if (!inside)
                kept.Add(line);
        }

        while (kept.Count > 0 && string.IsNullOrWhiteSpace(kept[^1]))
            kept.RemoveAt(kept.Count - 1);

        var pinList = pins
            .Where(p => !string.IsNullOrWhiteSpace(p.Ip) && !string.IsNullOrWhiteSpace(p.Domain))
            .ToList();

        var sb = new StringBuilder();
        foreach (var line in kept)
            sb.AppendLine(line);

        if (pinList.Count > 0)
        {
            if (kept.Count > 0)
                sb.AppendLine();

            sb.AppendLine(HostsBeginMarker);
            foreach (var pin in pinList)
            {
                var suffix = string.IsNullOrWhiteSpace(pin.Comment) ? string.Empty : $" # {pin.Comment.Trim()}";
                sb.AppendLine($"{pin.Ip.Trim()} {pin.Domain.Trim()}{suffix}");
            }

            sb.AppendLine(HostsEndMarker);
        }

        return sb.ToString();
    }

    public static async Task<(bool Ok, string Message)> ResetWinDivertServicesAsync(CancellationToken ct = default)
    {
        if (!IsAdministrator())
            return (false, "Для сброса драйвера WinDivert нужны права администратора.");

        var services = new[] { "WinDivert", "WinDivert14", "Monkey" };
        var cleaned = new List<string>();

        foreach (var svc in services)
        {
            var stop = await RunProcessAsync("sc.exe", ["stop", svc], ct).ConfigureAwait(false);
            var del = await RunProcessAsync("sc.exe", ["delete", svc], ct).ConfigureAwait(false);
            if (stop.ExitCode == 0 || del.ExitCode == 0)
                cleaned.Add(svc);
        }

        return cleaned.Count > 0
            ? (true, $"Сброшены службы драйвера: {string.Join(", ", cleaned)}.")
            : (true, "Зависших служб WinDivert/Monkey не обнаружено.");
    }

    /// <summary>Добавляет папку Nebula в исключения Windows Defender безопасно через переменную окружения.</summary>
    public static async Task<(bool Ok, string Message)> AddDefenderExclusionAsync(string folderPath, CancellationToken ct = default)
    {
        if (!IsAdministrator())
            return (false, "Для добавления исключения Defender нужны права администратора.");

        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add("Add-MpPreference -ExclusionPath $env:NEBULA_EXCL_PATH");
        psi.Environment["NEBULA_EXCL_PATH"] = Path.GetFullPath(folderPath).TrimEnd('\\');

        var res = await RunStartInfoAsync(psi, ct).ConfigureAwait(false);
        return res.ExitCode == 0
            ? (true, "Папка Nebula добавлена в исключения Windows Defender.")
            : (false, $"Defender отклонил запрос (возможно, активен сторонний антивирус): {FirstLine(res.Output)}");
    }

    public static async Task<bool> IsDefenderExcludedAsync(string folderPath, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add("[Console]::OutputEncoding = [Text.Encoding]::UTF8; (Get-MpPreference).ExclusionPath -join [char]10");

        var res = await RunStartInfoAsync(psi, ct).ConfigureAwait(false);
        if (res.ExitCode != 0)
            return false;

        var target = Path.GetFullPath(folderPath).TrimEnd('\\');
        foreach (var raw in res.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var entry = raw.Trim().TrimEnd('\\');
            if (entry.Length == 0)
                continue;

            if (target.Equals(entry, StringComparison.OrdinalIgnoreCase)
                || target.StartsWith(entry + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Сбрасывает системный DNS-кэш Windows (ipconfig /flushdns).</summary>
    public static async Task<(bool Ok, string Message)> FlushDnsCacheAsync(CancellationToken ct = default)
    {
        var res = await RunProcessAsync("ipconfig.exe", ["/flushdns"], ct).ConfigureAwait(false);
        return res.ExitCode == 0
            ? (true, "Системный кэш DNS Windows очищен.")
            : (false, $"Не удалось очистить DNS-кэш: {FirstLine(res.Output)}");
    }

    /// <summary>Добавляет или удаляет входящее правило Windows Firewall для LAN-режима Telegram WS Proxy.</summary>
    public static async Task<(bool Ok, string Message)> EnsureTelegramFirewallRuleAsync(int port, bool enable, CancellationToken ct = default)
    {
        const string ruleName = "Nebula Telegram WS Proxy (LAN)";
        if (!IsAdministrator())
            return (false, "Для настройки Windows Firewall нужны права администратора.");

        await RunProcessAsync("netsh.exe", ["advfirewall", "firewall", "delete", "rule", $"name={ruleName}"], ct).ConfigureAwait(false);
        if (!enable)
            return (true, "Правило Windows Firewall для LAN-прокси удалено.");

        var res = await RunProcessAsync("netsh.exe", [
            "advfirewall", "firewall", "add", "rule",
            $"name={ruleName}",
            "dir=in",
            "action=allow",
            "protocol=TCP",
            $"localport={port}",
            "profile=private,domain"
        ], ct).ConfigureAwait(false);

        return res.ExitCode == 0
            ? (true, $"Открыт локальный порт TCP {port} в Windows Firewall (частная сеть).")
            : (false, $"Не удалось добавить правило Firewall: {FirstLine(res.Output)}");
    }

    internal static async Task<(int ExitCode, string Output)> RunProcessAsync(string fileName, IReadOnlyList<string> args, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        return await RunStartInfoAsync(psi, ct).ConfigureAwait(false);
    }

    private static async Task<(int ExitCode, string Output)> RunStartInfoAsync(ProcessStartInfo psi, CancellationToken ct)
    {
        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
                return (-1, "Не удалось запустить процесс.");

            var outTask = proc.StandardOutput.ReadToEndAsync(ct);
            var errTask = proc.StandardError.ReadToEndAsync(ct);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(10));
            await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);

            var combined = (await outTask.ConfigureAwait(false) + "\n" + await errTask.ConfigureAwait(false)).Trim();
            return (proc.ExitCode, combined);
        }
        catch (Exception ex)
        {
            return (-1, ex.GetBaseException().Message);
        }
    }

    private static string FirstLine(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return "нет подробностей";

        var line = text.Split('\n', StringSplitOptions.RemoveEmptyEntries)[0].Trim();
        return line.Length > 120 ? line[..120] + "…" : line;
    }
}
