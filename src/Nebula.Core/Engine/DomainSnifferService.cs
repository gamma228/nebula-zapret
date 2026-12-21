using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.RegularExpressions;
using Nebula.Core.Models;

namespace Nebula.Core.Engine;

/// <summary>Домен, обнаруженный радаром доменов Nebula (SNI / DNS).</summary>
public sealed record SniffedDomainEntry(
    string Domain,
    string Source,
    int HitCount,
    bool AlreadyInBypass,
    bool AlreadyExcluded,
    DateTimeOffset LastSeen);

/// <summary>
/// Радар доменов Nebula (Live SNI + DNS Cache Diff):
/// 1) В реальном времени вылавливает TLS SNI / hostnames из журнала winws2;
/// 2) При запуске 12-секундного сканирования снимает разницу системного DNS-кэша Windows
///    (ipconfig /displaydns) + живой поток оркестратора, чтобы найти ВСЕ новые CDN-домены
///    проблемной игры или сайта и добавить их в обход в 1 клик.
/// </summary>
public sealed class DomainSnifferService
{
    private static readonly Regex HostEqRegex = new(
        @"(?:host|hostname|sni)\s*[:=]\s*([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex DisplayDnsRecordRegex = new(
        @"^\s*(?:Record Name|Имя записи)[^:]*:\s*([a-z0-9.-]+\.[a-z]{2,})\s*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly HashSet<string> NoiseSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "local", "lan", "home", "arpa", "msftconnecttest.com", "msftncsi.com",
        "windowsupdate.com", "microsoft.com", "windows.com", "telemetry.microsoft.com"
    };

    private readonly NebulaPaths _paths;
    private readonly ConcurrentDictionary<string, (string Source, int Hits, DateTimeOffset LastSeen)> _seen = new(StringComparer.OrdinalIgnoreCase);

    public DomainSnifferService(NebulaPaths paths)
    {
        _paths = paths;
    }

    /// <summary>Добавляет домен напрямую из нативного пакетного движка Nebula (TLS/HTTP/QUIC SNI).</summary>
    public void IngestHost(string? rawHost)
    {
        if (string.IsNullOrWhiteSpace(rawHost))
            return;

        var host = NormalizeSniffedHost(rawHost);
        if (host is not null)
            RecordDomain(host, "Nebula SNI");
    }

    /// <summary>Подаётся строка журнала для пассивного сбора SNI.</summary>
    public void IngestLogLine(string line)
    {
        foreach (var domain in ExtractDomainsFromLogLine(line))
            RecordDomain(domain, "Nebula SNI");
    }

    public static IReadOnlyList<string> ExtractDomainsFromLogLine(string? line)
    {
        if (string.IsNullOrWhiteSpace(line))
            return [];

        var results = new List<string>();
        foreach (Match m in HostEqRegex.Matches(line))
        {
            var host = NormalizeSniffedHost(m.Groups[1].Value);
            if (host is not null && !results.Contains(host, StringComparer.OrdinalIgnoreCase))
                results.Add(host);
        }

        return results;
    }

    public static HashSet<string> ParseDisplayDnsOutput(string output)
    {
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(output))
            return domains;

        foreach (var rawLine in output.Replace("\r\n", "\n").Split('\n'))
        {
            var m = DisplayDnsRecordRegex.Match(rawLine);
            if (m.Success)
            {
                var host = NormalizeSniffedHost(m.Groups[1].Value);
                if (host is not null)
                    domains.Add(host);
            }
        }

        return domains;
    }

    /// <summary>
    /// Запускает живой захват новых доменов на durationSeconds секунд:
    /// фиксирует снимок DNS-кэша до старта, ждёт открытия игры/сайта (обновляя прогресс каждую секунду)
    /// и возвращает все новые домены, появившиеся за это время (DNS + winws2 SNI).
    /// </summary>
    public async Task<IReadOnlyList<SniffedDomainEntry>> CaptureNewDomainsAsync(
        int durationSeconds = 12,
        Action<int>? onSecondsRemaining = null,
        CancellationToken ct = default)
    {
        var beforeDns = await SnapshotSystemDnsCacheAsync(ct).ConfigureAwait(false);
        var scanStarted = DateTimeOffset.Now;

        for (int remaining = durationSeconds; remaining > 0; remaining--)
        {
            onSecondsRemaining?.Invoke(remaining);
            await Task.Delay(1000, ct).ConfigureAwait(false);
        }

        onSecondsRemaining?.Invoke(0);
        var afterDns = await SnapshotSystemDnsCacheAsync(ct).ConfigureAwait(false);

        foreach (var domain in afterDns)
        {
            if (!beforeDns.Contains(domain))
                RecordDomain(domain, "Новый DNS");
        }

        return GetSnapshot(since: scanStarted.AddSeconds(-2));
    }

    public IReadOnlyList<SniffedDomainEntry> GetSnapshot(DateTimeOffset? since = null)
    {
        var bypassSet = LoadDomainSet("list-general.txt", "list-general-user.txt", "list-google.txt");
        var excludeSet = LoadDomainSet("list-exclude.txt", "list-exclude-user.txt");

        return _seen
            .Where(kv => since is null || kv.Value.LastSeen >= since.Value)
            .OrderByDescending(kv => kv.Value.LastSeen)
            .ThenByDescending(kv => kv.Value.Hits)
            .Take(80)
            .Select(kv => new SniffedDomainEntry(
                kv.Key,
                kv.Value.Source,
                kv.Value.Hits,
                MatchesDomainSet(kv.Key, bypassSet),
                MatchesDomainSet(kv.Key, excludeSet),
                kv.Value.LastSeen))
            .ToList();
    }

    public void Clear() => _seen.Clear();

    private void RecordDomain(string domain, string source)
    {
        var now = DateTimeOffset.Now;
        _seen.AddOrUpdate(
            domain,
            _ => (source, 1, now),
            (_, prev) => (source, prev.Hits + 1, now));
    }

    private static async Task<HashSet<string>> SnapshotSystemDnsCacheAsync(CancellationToken ct)
    {
        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "ipconfig.exe",
                    Arguments = "/displaydns",
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            proc.Start();
            var output = await proc.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            return ParseDisplayDnsOutput(output);
        }
        catch
        {
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }
    }

    private HashSet<string> LoadDomainSet(params string[] fileNames)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var fileName in fileNames)
        {
            var full = Path.Combine(_paths.ListsDir, fileName);
            if (!File.Exists(full))
                continue;

            try
            {
                foreach (var raw in File.ReadLines(full))
                {
                    var d = raw.Trim().TrimStart('^');
                    if (!string.IsNullOrWhiteSpace(d) && !d.StartsWith('#'))
                        set.Add(d);
                }
            }
            catch
            {
                // Игнорируем временную блокировку файла
            }
        }

        return set;
    }

    private static bool MatchesDomainSet(string host, HashSet<string> domainSet)
    {
        if (domainSet.Contains(host))
            return true;

        int dot = host.IndexOf('.');
        while (dot > 0 && dot < host.Length - 1)
        {
            var parent = host[(dot + 1)..];
            if (domainSet.Contains(parent))
                return true;
            dot = host.IndexOf('.', dot + 1);
        }

        return false;
    }

    private static string? NormalizeSniffedHost(string raw)
    {
        var host = raw.Trim().TrimEnd('.').ToLowerInvariant();
        if (host.Length < 4 || host.Length > 253 || !host.Contains('.'))
            return null;
        if (host.All(c => char.IsDigit(c) || c == '.'))
            return null;
        if (host.EndsWith(".in-addr.arpa", StringComparison.Ordinal) || host.EndsWith(".ip6.arpa", StringComparison.Ordinal))
            return null;

        foreach (var noise in NoiseSuffixes)
        {
            if (host.Equals(noise, StringComparison.OrdinalIgnoreCase)
                || host.EndsWith("." + noise, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
        }

        return host;
    }
}
