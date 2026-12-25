using System.Runtime.InteropServices;
using System.Text;

namespace Nebula.Core.GeoProxy;

/// <summary>
/// Управляет изолированным блоком # BEGIN NEBULA AI UNLOCKER в системном файле hosts,
/// направляя выбранные AI- и гео-домены на локальный прозрачный SNI-роутер (127.0.0.2:443).
/// Не затрагивает пользовательские записи hosts и блок Nebula Roblox CDN (# BEGIN NEBULA HOSTS PINS).
/// </summary>
public static class AiHostsManager
{
    public const string LoopbackBindIp = "127.0.0.2";
    public const string BeginMarker = "# BEGIN NEBULA AI UNLOCKER";
    public const string EndMarker = "# END NEBULA AI UNLOCKER";

    public static string SystemHostsPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");

    public static (bool Ok, string Message) ApplyHostsEntries(
        IEnumerable<string> hostnames,
        string? hostsFilePath = null)
    {
        var path = hostsFilePath ?? SystemHostsPath;
        try
        {
            var distinct = hostnames
                .Select(h => h.Trim().TrimEnd('.').ToLowerInvariant())
                .Where(h => !string.IsNullOrWhiteSpace(h) && h.Contains('.') && !h.Any(char.IsWhiteSpace))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(h => h, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var cleaned = RemoveManagedBlock(File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : string.Empty);

            var sb = new StringBuilder(cleaned.Length + distinct.Count * 40 + 128);
            sb.Append(cleaned.TrimEnd('\r', '\n'));
            if (sb.Length > 0)
                sb.Append("\r\n\r\n");

            if (distinct.Count > 0)
            {
                sb.Append(BeginMarker).Append("\r\n");
                sb.Append("# Управляется Nebula AI Unlocker (автоматически удаляется при выключении)\r\n");
                foreach (var host in distinct)
                    sb.Append(LoopbackBindIp).Append(' ').Append(host).Append("\r\n");
                sb.Append(EndMarker).Append("\r\n");
            }

            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
            if (hostsFilePath is null)
                FlushWindowsDnsCache();

            return (true, $"Прозрачный AI-маршрут (hosts → {LoopbackBindIp}) активен для {distinct.Count} доменов.");
        }
        catch (UnauthorizedAccessException)
        {
            return (false, "Нет прав администратора для записи в hosts (работает режим браузерного PAC).");
        }
        catch (Exception ex)
        {
            return (false, $"Не удалось обновить hosts для AI Unlocker: {ex.GetBaseException().Message}");
        }
    }

    public static (bool Ok, string Message) ClearHostsEntries(string? hostsFilePath = null)
    {
        var path = hostsFilePath ?? SystemHostsPath;
        try
        {
            if (!File.Exists(path))
                return (true, "hosts не найден.");

            var content = File.ReadAllText(path, Encoding.UTF8);
            if (!content.Contains(BeginMarker, StringComparison.Ordinal))
                return (true, "Блок Nebula AI Unlocker в hosts отсутствует.");

            var cleaned = RemoveManagedBlock(content);
            File.WriteAllText(path, cleaned, new UTF8Encoding(false));
            if (hostsFilePath is null)
                FlushWindowsDnsCache();

            return (true, "Блок Nebula AI Unlocker удалён из hosts.");
        }
        catch (Exception ex)
        {
            return (false, $"Не удалось очистить блок AI Unlocker в hosts: {ex.GetBaseException().Message}");
        }
    }

    public static bool HasManagedBlock(string? hostsFilePath = null)
    {
        var path = hostsFilePath ?? SystemHostsPath;
        try
        {
            return File.Exists(path) && File.ReadAllText(path, Encoding.UTF8).Contains(BeginMarker, StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    private static string RemoveManagedBlock(string content)
    {
        var lines = content.Replace("\r\n", "\n").Split('\n');
        var outLines = new List<string>(lines.Length);
        bool inside = false;

        foreach (var line in lines)
        {
            var trimmed = line.Trim();
            if (trimmed == BeginMarker)
            {
                inside = true;
                continue;
            }
            if (trimmed == EndMarker)
            {
                inside = false;
                continue;
            }
            if (!inside)
                outLines.Add(line);
        }

        // Убираем лишние пустые строки в самом конце
        while (outLines.Count > 0 && string.IsNullOrWhiteSpace(outLines[^1]))
            outLines.RemoveAt(outLines.Count - 1);

        return outLines.Count == 0 ? string.Empty : string.Join("\r\n", outLines) + "\r\n";
    }

    private static void FlushWindowsDnsCache()
    {
        try { DnsFlushResolverCache(); } catch { }
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern uint DnsFlushResolverCache();
}
