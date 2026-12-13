using System.Net;
using System.Net.Sockets;
using System.Diagnostics;
using Nebula.Core.SystemTools;

namespace Nebula.Core.SystemTools;

/// <summary>Расширенный профиль DNS с IPv4, IPv6 и DoH-шаблоном для Windows 11.</summary>
public sealed record DnsProviderProfile(
    string Id,
    string Name,
    string PrimaryV4,
    string SecondaryV4,
    string PrimaryV6,
    string SecondaryV6,
    string DohTemplate,
    string Description)
{
    public override string ToString() => Name;
}

/// <summary>Результат живого замера DNS-провайдера (UDP:53 + DoH).</summary>
public sealed record DnsBenchmarkResult(
    DnsProviderProfile Provider,
    bool UdpOk,
    int? UdpLatencyMs,
    bool DohOk,
    int? DohLatencyMs,
    string Verdict);

/// <summary>
/// Продвинутый менеджер DNS: живой бенчмарк UDP:53 + DoH, установка IPv4/IPv6 DNS,
/// пользовательский DNS и настройка нативного DNS-over-HTTPS (Windows 11 netsh dns encryption).
/// </summary>
public static class DnsManagerService
{
    public static IReadOnlyList<DnsProviderProfile> Providers { get; } =
    [
        new("cloudflare", "Cloudflare", "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
            "https://cloudflare-dns.com/dns-query", "Самый быстрый публичный DNS, поддерживает DoH/ECH"),
        new("google", "Google Public DNS", "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
            "https://dns.google/dns-query", "Надёжный глобальный резолвер Google"),
        new("quad9", "Quad9 (Security)", "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
            "https://dns.quad9.net/dns-query", "Защита от фишинга и вредоносных доменов"),
        new("adguard", "AdGuard DNS", "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
            "https://dns.adguard-dns.com/dns-query", "Блокирует рекламу и трекеры на уровне DNS"),
        new("opendns", "Cisco OpenDNS", "208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
            "https://doh.opendns.com/dns-query", "Стабильный альтернативный DNS Cisco"),
        new("comss", "Comss DNS", "92.223.109.31", "83.220.169.155", "", "",
            "https://dns.comss.one/dns-query", "Популярный DNS с умной маршрутизацией для сервисов"),
        new("controld", "Control D (Unfiltered)", "76.76.2.0", "76.76.10.0", "2606:1a40::", "2606:1a40:1::",
            "https://freedns.controld.com/p0", "Быстрый независимый DNS без фильтрации"),
        new("dhcp", "Автоматически (DHCP)", "", "", "", "", "",
            "Сбросить статический DNS и использовать сервер роутера/провайдера")
    ];

    /// <summary>Замеряет реальную задержку и доступность всех DNS-провайдеров (UDP:53 + DoH).</summary>
    public static async Task<IReadOnlyList<DnsBenchmarkResult>> BenchmarkAllAsync(CancellationToken ct = default)
    {
        var testable = Providers.Where(p => !string.IsNullOrWhiteSpace(p.PrimaryV4)).ToList();
        var tasks = testable.Select(p => BenchmarkOneAsync(p, ct));
        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        return results
            .OrderByDescending(r => r.UdpOk || r.DohOk)
            .ThenBy(r => r.UdpLatencyMs ?? r.DohLatencyMs ?? int.MaxValue)
            .ToList();
    }

    public static async Task<DnsBenchmarkResult> BenchmarkOneAsync(DnsProviderProfile provider, CancellationToken ct = default)
    {
        var udpTask = ProbeUdpDnsAsync(provider.PrimaryV4, "cloudflare.com", TimeSpan.FromSeconds(2.5), ct);
        var dohTask = ProbeDohAsync(provider.DohTemplate, TimeSpan.FromSeconds(3.5), ct);
        await Task.WhenAll(udpTask, dohTask).ConfigureAwait(false);

        var (udpOk, udpMs) = udpTask.Result;
        var (dohOk, dohMs) = dohTask.Result;

        string verdict;
        if (udpOk && dohOk)
            verdict = $"UDP {udpMs} мс · DoH {dohMs} мс";
        else if (udpOk)
            verdict = $"UDP {udpMs} мс · DoH недоступен";
        else if (dohOk)
            verdict = $"UDP блок · DoH {dohMs} мс";
        else
            verdict = "Недоступен у провайдера";

        return new DnsBenchmarkResult(provider, udpOk, udpMs, dohOk, dohMs, verdict);
    }

    /// <summary>Применяет DNS-профиль (IPv4 + опционально IPv6 + опционально Windows 11 Native DoH).</summary>
    public static async Task<(bool Ok, string Message)> ApplyProfileAsync(
        IReadOnlyList<NetworkAdapterInfo> adapters,
        DnsProviderProfile profile,
        bool enableIpv6,
        bool enableNativeDoh,
        CancellationToken ct = default)
    {
        if (!SystemToolsService.IsAdministrator())
            return (false, "Для изменения системного DNS и DoH требуются права администратора.");

        if (adapters.Count == 0)
            return (false, "Не выбран ни один активный сетевой адаптер.");

        int succeeded = 0;
        var errors = new List<string>();

        foreach (var adapter in adapters)
        {
            var idx = adapter.InterfaceIndex.ToString();

            if (string.IsNullOrWhiteSpace(profile.PrimaryV4))
            {
                var r4 = await SystemToolsService.RunProcessAsync("netsh.exe",
                    ["interface", "ipv4", "set", "dnsservers", $"name={idx}", "source=dhcp"], ct).ConfigureAwait(false);
                if (enableIpv6)
                {
                    await SystemToolsService.RunProcessAsync("netsh.exe",
                        ["interface", "ipv6", "set", "dnsservers", $"name={idx}", "source=dhcp"], ct).ConfigureAwait(false);
                }

                if (r4.ExitCode == 0) succeeded++;
                else errors.Add($"{adapter.Name}: {r4.Output}");
                continue;
            }

            var set4 = await SystemToolsService.RunProcessAsync("netsh.exe",
                ["interface", "ipv4", "set", "dnsservers", $"name={idx}", "source=static", $"address={profile.PrimaryV4}", "validate=no"], ct).ConfigureAwait(false);

            if (set4.ExitCode != 0)
            {
                errors.Add($"{adapter.Name}: {set4.Output}");
                continue;
            }

            if (!string.IsNullOrWhiteSpace(profile.SecondaryV4))
            {
                await SystemToolsService.RunProcessAsync("netsh.exe",
                    ["interface", "ipv4", "add", "dnsservers", $"name={idx}", $"address={profile.SecondaryV4}", "index=2", "validate=no"], ct).ConfigureAwait(false);
            }

            if (enableIpv6 && !string.IsNullOrWhiteSpace(profile.PrimaryV6))
            {
                await SystemToolsService.RunProcessAsync("netsh.exe",
                    ["interface", "ipv6", "set", "dnsservers", $"name={idx}", "source=static", $"address={profile.PrimaryV6}", "validate=no"], ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(profile.SecondaryV6))
                {
                    await SystemToolsService.RunProcessAsync("netsh.exe",
                        ["interface", "ipv6", "add", "dnsservers", $"name={idx}", $"address={profile.SecondaryV6}", "index=2", "validate=no"], ct).ConfigureAwait(false);
                }
            }

            succeeded++;
        }

        string dohNote = string.Empty;
        if (enableNativeDoh && !string.IsNullOrWhiteSpace(profile.PrimaryV4) && !string.IsNullOrWhiteSpace(profile.DohTemplate))
        {
            var dohRes = await ConfigureWindowsNativeDohAsync(profile.PrimaryV4, profile.SecondaryV4, profile.DohTemplate, ct).ConfigureAwait(false);
            dohNote = dohRes.Ok ? " + Windows DoH включён" : " (DoH не поддерживается версией ОС)";
        }

        await SystemToolsService.FlushDnsAsync(ct).ConfigureAwait(false);

        if (succeeded == 0)
            return (false, errors.Count > 0 ? errors[0] : "Не удалось применить DNS.");

        var scope = adapters.Count == 1 ? $"«{adapters[0].Name}»" : $"{succeeded} адапт.";
        return string.IsNullOrWhiteSpace(profile.PrimaryV4)
            ? (true, $"DNS сброшен на DHCP ({scope}).")
            : (true, $"Установлен {profile.Name} ({profile.PrimaryV4}) на {scope}{dohNote}.");
    }

    /// <summary>Настраивает шифрование DNS-over-HTTPS средствами Windows 11 (netsh dns add encryption).</summary>
    public static async Task<(bool Ok, string Message)> ConfigureWindowsNativeDohAsync(
        string primaryIp,
        string secondaryIp,
        string dohTemplate,
        CancellationToken ct = default)
    {
        if (!IPAddress.TryParse(primaryIp, out _) || !Uri.TryCreate(dohTemplate, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            return (false, "Некорректный IP или HTTPS-шаблон DoH.");

        var r1 = await SystemToolsService.RunProcessAsync("netsh.exe",
            BuildNativeDohArgs(primaryIp, dohTemplate), ct).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(secondaryIp) && IPAddress.TryParse(secondaryIp, out _))
        {
            await SystemToolsService.RunProcessAsync("netsh.exe",
                BuildNativeDohArgs(secondaryIp, dohTemplate), ct).ConfigureAwait(false);
        }

        return r1.ExitCode == 0
            ? (true, "Шифрование DoH настроено в Windows.")
            : (false, r1.Output);
    }

    public static IReadOnlyList<string> BuildNativeDohArgs(string ip, string dohTemplate) =>
    [
        "dns", "add", "encryption",
        $"server={ip}",
        $"dohtemplate={dohTemplate}",
        "autoupgrade=yes",
        "udpfallback=yes"
    ];

    /// <summary>Отправляет минимальный реальный DNS A-запрос по UDP:53 для точного замера скорости DNS.</summary>
    public static async Task<(bool Ok, int? LatencyMs)> ProbeUdpDnsAsync(string dnsIp, string domain, TimeSpan timeout, CancellationToken ct)
    {
        if (!IPAddress.TryParse(dnsIp, out var ip))
            return (false, null);

        var query = BuildDnsQueryPacket(domain, out ushort txId);
        using var udp = new UdpClient(ip.AddressFamily);
        var sw = Stopwatch.StartNew();

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            await udp.SendAsync(query, new IPEndPoint(ip, 53), cts.Token).ConfigureAwait(false);
            var resp = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
            sw.Stop();

            bool valid = resp.Buffer.Length >= 12
                && ((resp.Buffer[0] << 8) | resp.Buffer[1]) == txId
                && (resp.Buffer[2] & 0x80) != 0; // QR = response

            return valid ? (true, (int)sw.ElapsedMilliseconds) : (false, null);
        }
        catch
        {
            return (false, null);
        }
    }

    public static async Task<(bool Ok, int? LatencyMs)> ProbeDohAsync(string dohUrl, TimeSpan timeout, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(dohUrl) || !Uri.TryCreate(dohUrl, UriKind.Absolute, out _))
            return (false, null);

        var query = BuildDnsQueryPacket("cloudflare.com", out _);
        var b64 = Convert.ToBase64String(query).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var url = $"{dohUrl}?dns={b64}";

        var sw = Stopwatch.StartNew();
        try
        {
            using var http = new HttpClient { Timeout = timeout };
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Accept.ParseAdd("application/dns-message");
            req.Headers.UserAgent.ParseAdd("Nebula/2.0");

            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            sw.Stop();
            return resp.IsSuccessStatusCode ? (true, (int)sw.ElapsedMilliseconds) : (false, null);
        }
        catch
        {
            return (false, null);
        }
    }

    public static byte[] BuildDnsQueryPacket(string domain, out ushort transactionId)
    {
        transactionId = (ushort)Random.Shared.Next(1, 65535);
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(transactionId >> 8));
        ms.WriteByte((byte)(transactionId & 0xFF));
        ms.Write([0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // Standard RD=1, 1 question

        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = System.Text.Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }

        ms.WriteByte(0x00); // root label
        ms.Write([0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        return ms.ToArray();
    }
}
