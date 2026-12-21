using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using Nebula.Core.Engine;
using Nebula.Core.Models;

namespace Nebula.Core.Diagnostics;

/// <summary>Стадия сетевой проверки сайта.</summary>
public enum ProbeStage
{
    Dns,
    Tcp,
    Tls,
    Http,
    Ok
}

/// <summary>Результат пошаговой проверки сайта (DNS → TCP → TLS → HTTP).</summary>
public sealed record SiteProbeResult
{
    public required string Name { get; init; }
    public required string Host { get; init; }
    public bool Success { get; init; }
    public ProbeStage ReachedStage { get; init; }
    public int? DnsMs { get; init; }
    public int? TcpMs { get; init; }
    public int? TlsMs { get; init; }
    public int? HttpMs { get; init; }
    public int TotalMs { get; init; }
    public int? HttpStatusCode { get; init; }
    public string? ResolvedIp { get; init; }
    public string Summary { get; init; } = string.Empty;
}

/// <summary>Результат автоподбора для одной стратегии.</summary>
public sealed record StrategyBenchmarkEntry(
    StrategyInfo Strategy,
    int PassedCount,
    int TotalCount,
    int AverageLatencyMs,
    bool StartedOk,
    string Notes,
    IReadOnlyList<SiteProbeResult> Probes)
{
    public double Score => !StartedOk ? -1 : PassedCount * 1000.0 - AverageLatencyMs;
}

/// <summary>
/// Пошаговая диагностика соединений (DNS → TCP → TLS → HTTP) и автоматический
/// подбор лучшей стратегии Nebula Core v3 под текущего провайдера.
/// </summary>
public sealed class NetworkProbeService
{
    public static IReadOnlyList<(string Name, string Host)> QuickMonitorTargets { get; } =
    [
        ("YouTube", "www.youtube.com"),
        ("YouTube CDN", "i.ytimg.com"),
        ("Discord", "discord.com"),
        ("Discord CDN", "cdn.discordapp.com"),
        ("SoundCloud", "soundcloud.com"),
        ("SoundCloud Audio", "a-v2.sndcdn.com"),
        ("Roblox", "www.roblox.com"),
        ("Roblox CDN (Картинки)", "tr.rbxcdn.com"),
        ("Cloudflare", "www.cloudflare.com")
    ];

    public static IReadOnlyList<(string Name, string Host)> BenchmarkTargets { get; } =
    [
        ("YouTube", "www.youtube.com"),
        ("Googlevideo", "redirector.googlevideo.com"),
        ("Discord", "discord.com"),
        ("SoundCloud", "soundcloud.com"),
        ("Cloudflare", "www.cloudflare.com")
    ];

    /// <summary>Проверяет доступность домена по стадиям DNS → TCP:443 → TLS → HTTP.</summary>
    public async Task<SiteProbeResult> ProbeSiteAsync(
        string name,
        string hostOrUrl,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var first = await ProbeSiteSingleAttemptAsync(name, hostOrUrl, timeout, cancellationToken).ConfigureAwait(false);
        if (first.Success || cancellationToken.IsCancellationRequested)
            return first;

        // Если на 1-й попытке произошёл быстрый сброс TLS (например, оркестратор только что переключил рецепт
        // и прислал локальный RST для переподключения) — делаем 1 честный повтор, как реальный браузер.
        if (first.ReachedStage == ProbeStage.Tls && first.TotalMs < 2200)
        {
            await Task.Delay(150, cancellationToken).ConfigureAwait(false);
            var second = await ProbeSiteSingleAttemptAsync(name, hostOrUrl, timeout, cancellationToken).ConfigureAwait(false);
            if (second.Success)
                return second with { Summary = $"{second.Summary} (авто-повтор)" };
            return second;
        }

        return first;
    }

    private async Task<SiteProbeResult> ProbeSiteSingleAttemptAsync(
        string name,
        string hostOrUrl,
        TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        var host = CleanHost(hostOrUrl);
        if (string.IsNullOrWhiteSpace(host))
        {
            return new SiteProbeResult
            {
                Name = name,
                Host = hostOrUrl,
                Success = false,
                ReachedStage = ProbeStage.Dns,
                Summary = "Некорректный адрес"
            };
        }

        var stepTimeout = timeout ?? TimeSpan.FromSeconds(4);
        var totalSw = Stopwatch.StartNew();

        // 1. DNS
        IPAddress[] addresses;
        int dnsMs;
        var sw = Stopwatch.StartNew();
        try
        {
            using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            dnsCts.CancelAfter(stepTimeout);
            addresses = await Dns.GetHostAddressesAsync(host, dnsCts.Token).ConfigureAwait(false);
            dnsMs = (int)sw.ElapsedMilliseconds;
            if (addresses.Length == 0)
            {
                return new SiteProbeResult
                {
                    Name = name,
                    Host = host,
                    Success = false,
                    ReachedStage = ProbeStage.Dns,
                    DnsMs = dnsMs,
                    TotalMs = (int)totalSw.ElapsedMilliseconds,
                    Summary = "DNS вернул пустой ответ"
                };
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new SiteProbeResult
            {
                Name = name,
                Host = host,
                Success = false,
                ReachedStage = ProbeStage.Dns,
                TotalMs = (int)totalSw.ElapsedMilliseconds,
                Summary = "Таймаут DNS"
            };
        }
        catch (Exception ex)
        {
            return new SiteProbeResult
            {
                Name = name,
                Host = host,
                Success = false,
                ReachedStage = ProbeStage.Dns,
                TotalMs = (int)totalSw.ElapsedMilliseconds,
                Summary = $"Ошибка DNS: {ShortMsg(ex)}"
            };
        }

        var targetIp = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addresses[0];

        // 2. TCP:443
        using var tcp = new TcpClient(targetIp.AddressFamily);
        int tcpMs;
        sw.Restart();
        try
        {
            using var tcpCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            tcpCts.CancelAfter(stepTimeout);
            await tcp.ConnectAsync(targetIp, 443, tcpCts.Token).ConfigureAwait(false);
            tcpMs = (int)sw.ElapsedMilliseconds;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new SiteProbeResult
            {
                Name = name,
                Host = host,
                Success = false,
                ReachedStage = ProbeStage.Tcp,
                DnsMs = dnsMs,
                ResolvedIp = targetIp.ToString(),
                TotalMs = (int)totalSw.ElapsedMilliseconds,
                Summary = "Таймаут TCP:443 (возможна блокировка по IP)"
            };
        }
        catch (Exception ex)
        {
            return new SiteProbeResult
            {
                Name = name,
                Host = host,
                Success = false,
                ReachedStage = ProbeStage.Tcp,
                DnsMs = dnsMs,
                ResolvedIp = targetIp.ToString(),
                TotalMs = (int)totalSw.ElapsedMilliseconds,
                Summary = $"Сбой TCP: {ShortMsg(ex)}"
            };
        }

        // 3. TLS Handshake (главная точка срабатывания DPI!)
        int tlsMs;
        sw.Restart();
        using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
        try
        {
            using var tlsCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            tlsCts.CancelAfter(stepTimeout);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            }, tlsCts.Token).ConfigureAwait(false);
            tlsMs = (int)sw.ElapsedMilliseconds;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new SiteProbeResult
            {
                Name = name,
                Host = host,
                Success = false,
                ReachedStage = ProbeStage.Tls,
                DnsMs = dnsMs,
                TcpMs = tcpMs,
                ResolvedIp = targetIp.ToString(),
                TotalMs = (int)totalSw.ElapsedMilliseconds,
                Summary = "TLS завис (вероятно DPI-дроп ClientHello)"
            };
        }
        catch (Exception ex)
        {
            return new SiteProbeResult
            {
                Name = name,
                Host = host,
                Success = false,
                ReachedStage = ProbeStage.Tls,
                DnsMs = dnsMs,
                TcpMs = tcpMs,
                ResolvedIp = targetIp.ToString(),
                TotalMs = (int)totalSw.ElapsedMilliseconds,
                Summary = $"TLS сброшен DPI ({ShortMsg(ex)})"
            };
        }

        // 4. HTTP HEAD по уже открытому TLS-каналу
        int httpMs;
        sw.Restart();
        try
        {
            using var httpCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            httpCts.CancelAfter(stepTimeout);
            var reqBytes = System.Text.Encoding.ASCII.GetBytes(
                $"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 Nebula/1.0\r\nConnection: close\r\n\r\n");
            await ssl.WriteAsync(reqBytes, httpCts.Token).ConfigureAwait(false);
            await ssl.FlushAsync(httpCts.Token).ConfigureAwait(false);

            var buf = new byte[256];
            int read = await ssl.ReadAsync(buf, httpCts.Token).ConfigureAwait(false);
            httpMs = (int)sw.ElapsedMilliseconds;

            if (read <= 0)
            {
                return new SiteProbeResult
                {
                    Name = name,
                    Host = host,
                    Success = false,
                    ReachedStage = ProbeStage.Http,
                    DnsMs = dnsMs,
                    TcpMs = tcpMs,
                    TlsMs = tlsMs,
                    ResolvedIp = targetIp.ToString(),
                    TotalMs = (int)totalSw.ElapsedMilliseconds,
                    Summary = "Пустой HTTP-ответ (обрыв соединения)"
                };
            }

            var firstLine = System.Text.Encoding.ASCII.GetString(buf, 0, read).Split('\n')[0].Trim();
            int? statusCode = ParseHttpStatus(firstLine);

            return new SiteProbeResult
            {
                Name = name,
                Host = host,
                Success = statusCode is >= 100 and < 599,
                ReachedStage = ProbeStage.Ok,
                DnsMs = dnsMs,
                TcpMs = tcpMs,
                TlsMs = tlsMs,
                HttpMs = httpMs,
                HttpStatusCode = statusCode,
                ResolvedIp = targetIp.ToString(),
                TotalMs = (int)totalSw.ElapsedMilliseconds,
                Summary = statusCode.HasValue ? $"HTTP {statusCode.Value} · {totalSw.ElapsedMilliseconds} мс" : $"OK · {totalSw.ElapsedMilliseconds} мс"
            };
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new SiteProbeResult
            {
                Name = name,
                Host = host,
                Success = false,
                ReachedStage = ProbeStage.Http,
                DnsMs = dnsMs,
                TcpMs = tcpMs,
                TlsMs = tlsMs,
                ResolvedIp = targetIp.ToString(),
                TotalMs = (int)totalSw.ElapsedMilliseconds,
                Summary = "Таймаут HTTP после TLS"
            };
        }
        catch (Exception ex)
        {
            return new SiteProbeResult
            {
                Name = name,
                Host = host,
                Success = false,
                ReachedStage = ProbeStage.Http,
                DnsMs = dnsMs,
                TcpMs = tcpMs,
                TlsMs = tlsMs,
                ResolvedIp = targetIp.ToString(),
                TotalMs = (int)totalSw.ElapsedMilliseconds,
                Summary = $"Ошибка HTTP: {ShortMsg(ex)}"
            };
        }
    }

    public async Task<IReadOnlyList<SiteProbeResult>> ProbeAllQuickTargetsAsync(CancellationToken cancellationToken = default)
    {
        var tasks = QuickMonitorTargets.Select(t => ProbeSiteAsync(t.Name, t.Host, TimeSpan.FromSeconds(4), cancellationToken));
        return await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    /// <summary>
    /// Автоподбор: последовательно запускает каждую стратегию-кандидат, проверяет ключевые сервисы
    /// и возвращает отсортированный рейтинг от лучшей к худшей.
    /// </summary>
    public async Task<IReadOnlyList<StrategyBenchmarkEntry>> BenchmarkStrategiesAsync(
        ZapretEngineService engine,
        IReadOnlyList<StrategyInfo> candidates,
        NebulaSettings settings,
        IProgress<(int Index, int Total, string Status, StrategyBenchmarkEntry? Completed)>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var results = new List<StrategyBenchmarkEntry>();
        var previousStatus = engine.CurrentStatus;
        bool wasRunning = previousStatus.State == EngineState.Running;
        var previousStrategy = previousStatus.ActiveStrategy;

        try
        {
            for (int i = 0; i < candidates.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var candidate = candidates[i];
                progress?.Report((i + 1, candidates.Count, $"Тестирую «{candidate.Name}»…", null));

                var (ok, msg) = await engine.StartAsync(candidate, settings, cancellationToken).ConfigureAwait(false);
                if (!ok)
                {
                    var failed = new StrategyBenchmarkEntry(candidate, 0, BenchmarkTargets.Count, 0, false, msg, []);
                    results.Add(failed);
                    progress?.Report((i + 1, candidates.Count, $"Не запустилась «{candidate.Name}»", failed));
                    continue;
                }

                // Небольшая пауза для стабилизации WinDivert
                await Task.Delay(900, cancellationToken).ConfigureAwait(false);

                var probeTasks = BenchmarkTargets.Select(t => ProbeSiteAsync(t.Name, t.Host, TimeSpan.FromSeconds(3.5), cancellationToken));
                var probes = await Task.WhenAll(probeTasks).ConfigureAwait(false);
                int passed = probes.Count(p => p.Success);
                int avgMs = passed > 0 ? (int)Math.Round(probes.Where(p => p.Success).Average(p => p.TotalMs)) : 0;

                var entry = new StrategyBenchmarkEntry(
                    candidate,
                    passed,
                    probes.Length,
                    avgMs,
                    true,
                    passed == probes.Length ? "Все сервисы доступны" : $"Пройдено {passed} из {probes.Length}",
                    probes);

                results.Add(entry);
                progress?.Report((i + 1, candidates.Count, $"Готово: {candidate.Name} ({passed}/{probes.Length})", entry));
            }
        }
        finally
        {
            if (wasRunning && previousStrategy is not null && !cancellationToken.IsCancellationRequested)
                await engine.StartAsync(previousStrategy, settings, CancellationToken.None).ConfigureAwait(false);
            else
                await engine.StopAsync(CancellationToken.None).ConfigureAwait(false);
        }

        return results.OrderByDescending(r => r.Score).ToList();
    }

    public static string CleanHost(string raw)
    {
        var trimmed = (raw ?? string.Empty).Trim();
        if (trimmed.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            return uri.Host;

        int slash = trimmed.IndexOf('/');
        if (slash >= 0)
            trimmed = trimmed[..slash];

        int colon = trimmed.IndexOf(':');
        if (colon >= 0)
            trimmed = trimmed[..colon];

        return trimmed.Trim();
    }

    private static int? ParseHttpStatus(string statusLine)
    {
        var parts = statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && int.TryParse(parts[1], out int code))
            return code;

        return null;
    }

    private static string ShortMsg(Exception ex)
    {
        var msg = ex.GetBaseException().Message.Trim();
        return msg.Length > 72 ? msg[..72] + "…" : msg;
    }
}
