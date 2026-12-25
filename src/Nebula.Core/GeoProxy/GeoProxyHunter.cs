using System.Collections.Concurrent;
using System.Net.Http;

namespace Nebula.Core.GeoProxy;

/// <summary>
/// Параллельный охотник за живыми бесплатными нероссийскими узлами (DE, NL, PL, FR, GB, US, FI, SE, KZ):
/// за 2–5 секунд опрашивает свежие открытые фиды и проверяет РЕАЛЬНОЕ TLS 1.3 соединение до www.tiktok.com,
/// отбирая топ самых быстрых рабочих узлов.
/// </summary>
public sealed class GeoProxyHunter
{
    private sealed record FeedSource(string Country, UpstreamProxyScheme DefaultScheme, string Url);

    private static readonly FeedSource[] Feeds =
    [
        new("EU", UpstreamProxyScheme.Socks5, "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=3500&country=DE,NL,FI,SE,PL,GB,FR,LT,EE,KZ,US"),
        new("EU", UpstreamProxyScheme.Http, "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=3500&country=DE,NL,FI,SE,PL,GB,FR,LT,EE,KZ,US&ssl=yes&anonymity=all"),
        new("DE", UpstreamProxyScheme.Socks5, "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/DE/data.txt"),
        new("NL", UpstreamProxyScheme.Socks5, "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/NL/data.txt"),
        new("PL", UpstreamProxyScheme.Socks5, "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/PL/data.txt"),
        new("FR", UpstreamProxyScheme.Socks5, "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/FR/data.txt"),
        new("GB", UpstreamProxyScheme.Socks5, "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/GB/data.txt"),
        new("US", UpstreamProxyScheme.Socks5, "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/US/data.txt")
    ];

    public Task<IReadOnlyList<GeoProxyEndpoint>> HuntLiveTikTokNodesAsync(
        int desiredCount = 5,
        int maxProbes = 180,
        Action<string>? onProgress = null,
        CancellationToken ct = default) =>
        HuntLiveNodesAsync(probeAi: false, probeTikTok: true, desiredCount, maxProbes, onProgress, ct);

    public async Task<IReadOnlyList<GeoProxyEndpoint>> HuntLiveNodesAsync(
        bool probeAi,
        bool probeTikTok,
        int desiredCount = 5,
        int maxProbes = 180,
        Action<string>? onProgress = null,
        CancellationToken ct = default)
    {
        onProgress?.Invoke("Загружаю списки зарубежных узлов (DE, NL, PL, FR, GB, US)…");

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(7) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Nebula/3.6");

        var perCountryBuckets = new ConcurrentBag<(string Country, List<GeoProxyEndpoint> Nodes)>();

        await Task.WhenAll(Feeds.Select(async feed =>
        {
            try
            {
                var content = await http.GetStringAsync(feed.Url, ct).ConfigureAwait(false);
                var list = new List<GeoProxyEndpoint>();
                foreach (var raw in content.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    if (GeoProxyEndpoint.TryParse(raw, out var ep, feed.DefaultScheme, feed.Country, isCustom: false) && ep is not null)
                        list.Add(ep);
                }

                if (list.Count > 0)
                    perCountryBuckets.Add((feed.Country, list));
            }
            catch
            {
                // Один недоступный фид не мешает остальным
            }
        })).ConfigureAwait(false);

        // Равномерно перемешиваем кандидатов из разных европейских стран (round-robin), убирая дубликаты
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var candidates = new List<GeoProxyEndpoint>(maxProbes);
        var rng = Random.Shared;

        var shuffledBuckets = perCountryBuckets
            .Select(b =>
            {
                var arr = b.Nodes.ToArray();
                rng.Shuffle(arr);
                return arr;
            })
            .ToList();

        int depth = 0;
        while (candidates.Count < maxProbes)
        {
            bool addedAny = false;
            foreach (var arr in shuffledBuckets)
            {
                if (depth < arr.Length)
                {
                    addedAny = true;
                    var ep = arr[depth];
                    if (seen.Add(ep.Key))
                    {
                        candidates.Add(ep);
                        if (candidates.Count >= maxProbes)
                            break;
                    }
                }
            }

            if (!addedAny)
                break;
            depth++;
        }

        if (candidates.Count == 0)
            return [];

        string primaryHost = probeAi ? "gemini.google.com" : "www.tiktok.com";
        string primaryLabel = probeAi ? "AI (Gemini)" : "TikTok";
        onProgress?.Invoke($"Проверяю {candidates.Count} зарубежных узлов напрямую до {primaryHost}…");

        var winners = new ConcurrentBag<GeoProxyEndpoint>();
        using var earlyStopCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var sem = new SemaphoreSlim(60);
        int tested = 0;

        var probeTasks = candidates.Select(async cand =>
        {
            if (earlyStopCts.IsCancellationRequested)
                return;

            try
            {
                await sem.WaitAsync(earlyStopCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            try
            {
                if (earlyStopCts.IsCancellationRequested)
                    return;

                var (ok, ms, _) = await GeoProxyUpstreamConnector.ProbeHostTlsAsync(
                    cand,
                    primaryHost,
                    "/robots.txt",
                    TimeSpan.FromMilliseconds(3200),
                    earlyStopCts.Token).ConfigureAwait(false);

                int done = Interlocked.Increment(ref tested);
                if (ok)
                {
                    string tag = probeAi ? "AI ✓" : "TikTok ✓";
                    if (probeAi && probeTikTok && !earlyStopCts.IsCancellationRequested)
                    {
                        var (ttOk, _, _) = await GeoProxyUpstreamConnector.ProbeHostTlsAsync(
                            cand, "www.tiktok.com", "/robots.txt", TimeSpan.FromMilliseconds(2200), earlyStopCts.Token).ConfigureAwait(false);
                        if (ttOk)
                            tag = "AI + TikTok ✓";
                    }

                    winners.Add(cand with { LatencyMs = ms, IsAlive = true, VerifiedTag = tag });
                    onProgress?.Invoke($"Найдено живых узлов ({primaryLabel}): {winners.Count}/{desiredCount} (лучший: {cand.Country} {ms} мс)…");
                    if (winners.Count >= desiredCount)
                        earlyStopCts.Cancel();
                }
                else if (done % 25 == 0)
                {
                    onProgress?.Invoke($"Проверено {done}/{candidates.Count} узлов, найдено живых: {winners.Count}…");
                }
            }
            finally
            {
                sem.Release();
            }
        });

        try
        {
            await Task.WhenAll(probeTasks).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Обычная ранняя остановка после набора desiredCount живых узлов
        }

        return winners
            .OrderBy(w => w.LatencyMs)
            .ToList();
    }
}
