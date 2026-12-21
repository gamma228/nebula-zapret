using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;

namespace Nebula.Core.SystemTools;

/// <summary>Результат диагностики/автопочинки Roblox CDN (tr.rbxcdn.com) без VPN.</summary>
public sealed record RobloxCdnFixResult(
    bool Ok,
    bool Changed,
    string? ResolvedIp,
    int? LatencyMs,
    string Message);

/// <summary>
/// Автоматический фикс картинок, аватаров, профилей и инвентаря Roblox в РФ без VPN.
/// Причина проблемы: GeoDNS Roblox (nspx1.roblox.com) возвращает пустой A-ответ (NODATA) для tr.rbxcdn.com
/// при запросах с российских DNS и Google DNS (EDNS Client Subnet).
/// Сервис динамически находит живой быстрый Akamai-edge IP через trak.rbxcdn.com / edgesuite / 1.1.1.1 DoH,
/// проверяет реальное TLS-рукопожатие SNI=tr.rbxcdn.com и закрепляет его в изолированном блоке # BEGIN NEBULA файла hosts.
/// </summary>
public static class RobloxCdnFixService
{
    public const string TargetDomain = "tr.rbxcdn.com";
    public const string PinComment = "Nebula Roblox CDN Auto-Fix";

    private static readonly string[] FallbackAkamaiCnames =
    [
        "trak.rbxcdn.com",
        "tr.rbxcdn.com.edgesuite.net"
    ];

    /// <summary>
    /// Проверяет доступность tr.rbxcdn.com и при сбое DNS/TLS автоматически находит и прописывает живой Akamai IP
    /// в управляемый блок hosts + очищает DNS-кэш Windows.
    /// </summary>
    public static async Task<RobloxCdnFixResult> EnsureRobloxCdnFixedAsync(
        bool forceReprobe = false,
        string? hostsFilePath = null,
        CancellationToken ct = default)
    {
        // 1. Если не принудительный перескан — проверяем, работает ли tr.rbxcdn.com уже сейчас
        if (!forceReprobe)
        {
            var currentCheck = await CheckCurrentSystemResolutionAsync(ct).ConfigureAwait(false);
            if (currentCheck.Ok)
            {
                return new RobloxCdnFixResult(
                    true,
                    Changed: false,
                    currentCheck.Ip,
                    currentCheck.LatencyMs,
                    $"Roblox CDN ({TargetDomain}) уже работает ({currentCheck.Ip}, {currentCheck.LatencyMs} мс).");
            }
        }

        // 2. Собираем живых кандидатов IPv4 из Akamai CNAME (работает на любом РФ DNS!) и Cloudflare DoH (без ECS)
        var candidates = await DiscoverLiveCandidatesAsync(ct).ConfigureAwait(false);
        if (candidates.Count == 0)
        {
            return new RobloxCdnFixResult(
                false,
                Changed: false,
                null,
                null,
                "Не удалось получить живые Akamai-адреса для tr.rbxcdn.com (проверьте подключение к интернету).");
        }

        // 3. Параллельно проверяем реальное TCP:443 + TLS SNI=tr.rbxcdn.com рукопожатие (до 2 попыток на случай ротации)
        var probeTasks = candidates.Select(ip => ProbeIpTlsWithRetryAsync(ip, TargetDomain, TimeSpan.FromSeconds(3), ct));
        var results = await Task.WhenAll(probeTasks).ConfigureAwait(false);
        var best = results
            .Where(r => r.Ok)
            .OrderBy(r => r.LatencyMs)
            .FirstOrDefault();

        if (!best.Ok || string.IsNullOrWhiteSpace(best.Ip))
        {
            return new RobloxCdnFixResult(
                false,
                Changed: false,
                null,
                null,
                "Ни один из найденных Akamai IP не ответил на TLS tr.rbxcdn.com (включите обход DPI и повторите).");
        }

        if (hostsFilePath is null && !SystemToolsService.IsAdministrator())
        {
            return new RobloxCdnFixResult(
                false,
                Changed: false,
                best.Ip,
                best.LatencyMs,
                $"Найден рабочий IP Roblox CDN ({best.Ip}, {best.LatencyMs} мс), но для записи в hosts нужны права администратора.");
        }

        // 4. Аккуратно обновляем только запись tr.rbxcdn.com внутри изолированного блока # BEGIN NEBULA
        var existingPins = SystemToolsService.ReadManagedHostsPins(hostsFilePath)
            .Where(p => !p.Domain.Equals(TargetDomain, StringComparison.OrdinalIgnoreCase))
            .ToList();
        existingPins.Add(new HostPinEntry(best.Ip, TargetDomain, PinComment));

        var (saved, saveMsg) = SystemToolsService.SaveManagedHostsPins(existingPins, hostsFilePath);
        if (!saved)
        {
            return new RobloxCdnFixResult(false, false, best.Ip, best.LatencyMs, saveMsg);
        }

        if (hostsFilePath is null)
            await SystemToolsService.FlushDnsCacheAsync(ct).ConfigureAwait(false);

        return new RobloxCdnFixResult(
            true,
            Changed: true,
            best.Ip,
            best.LatencyMs,
            $"Roblox CDN исправлен без VPN: {TargetDomain} → {best.Ip} (TLS OK, {best.LatencyMs} мс). Картинки, аватары и инвентарь восстановлены.");
    }

    /// <summary>Удаляет управляемый пин tr.rbxcdn.com из блока Nebula в файле hosts.</summary>
    public static async Task<(bool Ok, string Message)> RemovePinAsync(string? hostsFilePath = null, CancellationToken ct = default)
    {
        var kept = SystemToolsService.ReadManagedHostsPins(hostsFilePath)
            .Where(p => !p.Domain.Equals(TargetDomain, StringComparison.OrdinalIgnoreCase))
            .ToList();
        var (ok, msg) = SystemToolsService.SaveManagedHostsPins(kept, hostsFilePath);
        if (ok && hostsFilePath is null)
            await SystemToolsService.FlushDnsCacheAsync(ct).ConfigureAwait(false);
        return (ok, ok ? "Пин Roblox CDN (tr.rbxcdn.com) удалён из hosts." : msg);
    }

    public static IReadOnlyList<string> ParseCloudflareDohIpv4Answers(string json)
    {
        var ips = new List<string>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("Answer", out var answers) || answers.ValueKind != JsonValueKind.Array)
                return ips;

            foreach (var item in answers.EnumerateArray())
            {
                if (!item.TryGetProperty("type", out var typeEl) || typeEl.GetInt32() != 1)
                    continue;
                if (!item.TryGetProperty("data", out var dataEl))
                    continue;

                var raw = dataEl.GetString()?.Trim();
                if (!string.IsNullOrWhiteSpace(raw)
                    && IPAddress.TryParse(raw, out var addr)
                    && addr.AddressFamily == AddressFamily.InterNetwork
                    && !IPAddress.IsLoopback(addr))
                {
                    ips.Add(addr.ToString());
                }
            }
        }
        catch
        {
            // Игнорируем некорректный JSON
        }

        return ips;
    }

    private static async Task<(bool Ok, string? Ip, int LatencyMs)> CheckCurrentSystemResolutionAsync(CancellationToken ct)
    {
        try
        {
            using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            dnsCts.CancelAfter(TimeSpan.FromSeconds(2.5));
            var addrs = await Dns.GetHostAddressesAsync(TargetDomain, dnsCts.Token).ConfigureAwait(false);
            var ipv4 = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));
            if (ipv4 is null)
                return (false, null, 0);

            return await ProbeIpTlsAsync(ipv4.ToString(), TargetDomain, TimeSpan.FromSeconds(2.5), ct).ConfigureAwait(false);
        }
        catch
        {
            return (false, null, 0);
        }
    }

    private static async Task<List<string>> DiscoverLiveCandidatesAsync(CancellationToken ct)
    {
        var unique = new HashSet<string>(StringComparer.Ordinal);

        // Источник 1: прямые Akamai CNAME (trak.rbxcdn.com / tr.rbxcdn.com.edgesuite.net) — резолвятся даже через РФ DNS!
        foreach (var alias in FallbackAkamaiCnames)
        {
            try
            {
                using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                dnsCts.CancelAfter(TimeSpan.FromSeconds(3));
                var addrs = await Dns.GetHostAddressesAsync(alias, dnsCts.Token).ConfigureAwait(false);
                foreach (var a in addrs)
                {
                    if (a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))
                        unique.Add(a.ToString());
                }
            }
            catch
            {
                // Пробуем следующий источник
            }
        }

        // Источник 2: Cloudflare 1.1.1.1 DoH (не отправляет EDNS Client Subnet, поэтому GeoDNS отдаёт рабочие Akamai IP)
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(4) };
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://1.1.1.1/dns-query?name={TargetDomain}&type=A");
            req.Headers.Add("Accept", "application/dns-json");
            req.Headers.UserAgent.ParseAdd("Nebula/3.1");
            using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                foreach (var ip in ParseCloudflareDohIpv4Answers(json))
                    unique.Add(ip);
            }
        }
        catch
        {
            // DoH может быть временно недоступен — достаточно Akamai CNAME
        }

        return unique.Take(8).ToList();
    }

    private static async Task<(bool Ok, string Ip, int LatencyMs)> ProbeIpTlsWithRetryAsync(
        string ip,
        string sniHost,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var first = await ProbeIpTlsAsync(ip, sniHost, timeout, ct).ConfigureAwait(false);
        if (first.Ok || ct.IsCancellationRequested)
            return first;

        await Task.Delay(200, ct).ConfigureAwait(false);
        return await ProbeIpTlsAsync(ip, sniHost, timeout, ct).ConfigureAwait(false);
    }

    private static async Task<(bool Ok, string Ip, int LatencyMs)> ProbeIpTlsAsync(
        string ip,
        string sniHost,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);

            using var tcp = new TcpClient(AddressFamily.InterNetwork);
            await tcp.ConnectAsync(IPAddress.Parse(ip), 443, cts.Token).ConfigureAwait(false);

            using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = sniHost,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            }, cts.Token).ConfigureAwait(false);

            return (true, ip, (int)sw.ElapsedMilliseconds);
        }
        catch
        {
            return (false, ip, int.MaxValue);
        }
    }
}
