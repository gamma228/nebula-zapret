using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Nebula.Core.Engine;
using Nebula.Core.Models;

namespace Nebula.Core.GeoProxy;

/// <summary>
/// Нативный C# (.NET 9) локальный Split-Tunnel прокси + PAC-сервер для точечного гео-обхода (TikTok и др.):
/// - Отдаёт http://127.0.0.1:{port}/nebula-geo.pac для мгновенной работы прямо в обычном браузере с вашим аккаунтом;
/// - Пропускает через зарубежный узел ТОЛЬКО выбранные домены (TikTok, ChatGPT, Spotify и др.),
///   оставляя игры, Discord, YouTube и банки 100% напрямую (DIRECT);
/// - Автоматически переключается на резервный узел при сбое прямо во время запроса (failover)
///   и пополняет пул живых узлов в фоне.
/// </summary>
public sealed class GeoProxyService : IDisposable
{
    private readonly Action<LogLevel, string, string>? _log;
    private readonly GeoProxyHunter _hunter = new();
    private readonly SystemPacManager _pacManager = new();
    private readonly object _poolLock = new();
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);

    private TcpListener? _listener;
    private LocalSniProxyServer? _sniServer;
    private int _pinnedHostsCount;
    private CancellationTokenSource? _runCts;
    private Task? _acceptLoop;
    private GeoProxySettings _activeSettings = new();
    private List<string> _activeDomains = [];
    private string _pacScript = string.Empty;
    private List<GeoProxyEndpoint> _pool = [];
    private int _activeIndex;
    private int _replenishing;

    private int _activeConnections;
    private long _totalRequests;
    private long _failoversCount;
    private long _bytesTransferred;

    private GeoProxyStatus _status = new(GeoProxyState.Stopped, "Остановлен", 10808, false, false, 0, null, 0, 0, 0, 0, 0);

    public GeoProxyStatus CurrentStatus => _status;
    public event Action<GeoProxyStatus>? StatusChanged;
    public event Action<IReadOnlyList<GeoProxyEndpoint>>? PoolUpdated;

    public GeoProxyService(Action<LogLevel, string, string>? log = null)
    {
        _log = log;
    }

    public string GetPacUrl(int? port = null) => $"http://127.0.0.1:{port ?? _activeSettings.LocalPort}/nebula-geo.pac";

    public IReadOnlyList<GeoProxyEndpoint> GetPoolSnapshot()
    {
        lock (_poolLock)
            return _pool.ToList();
    }

    public async Task<(bool Ok, string Message)> StartAsync(GeoProxySettings settings, CancellationToken ct = default)
    {
        await _lifecycleLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await StopInternalAsync().ConfigureAwait(false);

            _activeSettings = settings.Clone();
            _activeSettings.EnsureValidDefaults();
            _activeDomains = GeoServicePacks.ResolveActiveDomains(_activeSettings).ToList();
            _pacScript = SystemPacManager.BuildPacScript(_activeSettings.LocalPort, _activeDomains);

            var customNodes = ParseCustomUpstreams(_activeSettings.CustomUpstreams);
            var initialPool = new List<GeoProxyEndpoint>();
            bool probeAi = GeoServicePacks.HasAnyAiPackEnabled(_activeSettings);
            bool probeTikTok = GeoServicePacks.HasTikTokEnabled(_activeSettings);

            UpdateStatus(GeoProxyState.Searching, probeAi
                ? "Ищу быстрый зарубежный узел для нейросетей и TikTok…"
                : "Ищу быстрый зарубежный узел для TikTok…");

            if (customNodes.Count > 0)
            {
                Log(LogLevel.Info, $"Проверяю {customNodes.Count} пользовательских прокси…");
                var probedCustom = await ProbeCustomNodesAsync(customNodes, probeAi, ct).ConfigureAwait(false);
                initialPool.AddRange(probedCustom);
            }

            if (initialPool.Count == 0 && _activeSettings.EnableAutoFreeProxyHunt)
            {
                var hunted = await _hunter.HuntLiveNodesAsync(
                    probeAi: probeAi,
                    probeTikTok: probeTikTok,
                    desiredCount: 5,
                    maxProbes: 180,
                    msg => UpdateStatus(GeoProxyState.Searching, msg),
                    ct).ConfigureAwait(false);
                initialPool.AddRange(hunted);
            }

            if (initialPool.Count == 0 && customNodes.Count > 0)
                initialPool.AddRange(customNodes);

            if (initialPool.Count == 0)
            {
                UpdateStatus(GeoProxyState.Faulted, "Не найдено живых зарубежных узлов.", lastError: "Попробуйте повторить поиск или укажите свой SOCKS5/HTTP прокси.");
                return (false, "Не удалось найти живой зарубежный узел. Повторите попытку или вставьте свой SOCKS5/HTTP прокси.");
            }

            lock (_poolLock)
            {
                _pool = initialPool;
                _activeIndex = 0;
            }
            PoolUpdated?.Invoke(GetPoolSnapshot());

            _listener = new TcpListener(IPAddress.Loopback, _activeSettings.LocalPort);
            _listener.Start();

            if (_activeSettings.AutoConfigureSystemPac)
            {
                var (pacOk, pacMsg) = _pacManager.EnablePac(GetPacUrl(_activeSettings.LocalPort));
                Log(pacOk ? LogLevel.Info : LogLevel.Warning, pacMsg);
            }

            // Прозрачный Layer-4 TLS SNI-роутер (127.0.0.2:443 + hosts без MITM) для десктопных приложений, IDE и CLI!
            if (_activeSettings.EnableDesktopAppSniRouter)
            {
                var hostsEntries = GeoServicePacks.ResolveExactHostsEntries(_activeSettings);
                if (hostsEntries.Count > 0)
                {
                    var sniSrv = new LocalSniProxyServer(
                        IPAddress.Parse(AiHostsManager.LoopbackBindIp),
                        httpsPort: 443,
                        httpPort: 80,
                        ConnectUpstreamForSniAsync,
                        bytes => Interlocked.Add(ref _bytesTransferred, bytes),
                        () => { Interlocked.Increment(ref _activeConnections); Interlocked.Increment(ref _totalRequests); },
                        () => { Interlocked.Decrement(ref _activeConnections); if (_status.State == GeoProxyState.Running) PublishMetricsSnapshot(); });

                    var (sniOk, sniMsg) = sniSrv.Start();
                    if (sniOk)
                    {
                        var (hostsOk, hostsMsg) = AiHostsManager.ApplyHostsEntries(hostsEntries);
                        if (hostsOk)
                        {
                            _sniServer = sniSrv;
                            _pinnedHostsCount = hostsEntries.Count;
                            Log(LogLevel.Info, $"{sniMsg} {hostsMsg}");
                        }
                        else
                        {
                            sniSrv.Dispose();
                            Log(LogLevel.Warning, hostsMsg);
                        }
                    }
                    else
                    {
                        sniSrv.Dispose();
                        Log(LogLevel.Warning, $"{sniMsg} (браузерный PAC продолжает работать).");
                    }
                }
            }

            _runCts = new CancellationTokenSource();
            _acceptLoop = Task.Run(() => AcceptLoopAsync(_listener, _runCts.Token));

            var active = GetActiveUpstream();
            var modeHint = _sniServer is not null ? $" · Приложения/IDE ({_pinnedHostsCount} доменов) + Браузеры" : " · Браузеры (PAC)";
            var startMsg = $"AI / Гео-обход запущен через {active?.DisplayLabel ?? "узел"}{modeHint}.";
            Log(LogLevel.Info, startMsg);
            UpdateStatus(GeoProxyState.Running, $"Активен · {active?.DisplayLabel}");
            return (true, startMsg);
        }
        catch (SocketException sex)
        {
            await StopInternalAsync().ConfigureAwait(false);
            var err = $"Порт {_activeSettings.LocalPort} занят другой программой ({sex.Message}). Измените порт в настройках TikTok / Гео-обхода.";
            UpdateStatus(GeoProxyState.Faulted, err, err);
            return (false, err);
        }
        catch (Exception ex)
        {
            await StopInternalAsync().ConfigureAwait(false);
            var err = $"Ошибка запуска гео-обхода: {ex.GetBaseException().Message}";
            UpdateStatus(GeoProxyState.Faulted, err, err);
            return (false, err);
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async Task StopAsync()
    {
        await _lifecycleLock.WaitAsync().ConfigureAwait(false);
        try
        {
            await StopInternalAsync().ConfigureAwait(false);
            UpdateStatus(GeoProxyState.Stopped, "Остановлен");
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>Принудительно пересканирует и обновляет список живых зарубежных узлов (работает и на лету, и при остановленном сервисе).</summary>
    public async Task<(bool Ok, IReadOnlyList<GeoProxyEndpoint> Nodes, string Message)> RescanNodesAsync(
        GeoProxySettings settings,
        Action<string>? onProgress = null,
        CancellationToken ct = default)
    {
        var customNodes = ParseCustomUpstreams(settings.CustomUpstreams);
        var found = new List<GeoProxyEndpoint>();
        bool probeAi = GeoServicePacks.HasAnyAiPackEnabled(settings);
        bool probeTikTok = GeoServicePacks.HasTikTokEnabled(settings);

        if (customNodes.Count > 0)
        {
            onProgress?.Invoke($"Проверяю {customNodes.Count} своих прокси…");
            found.AddRange(await ProbeCustomNodesAsync(customNodes, probeAi, ct).ConfigureAwait(false));
        }

        if (settings.EnableAutoFreeProxyHunt || found.Count == 0)
        {
            var hunted = await _hunter.HuntLiveNodesAsync(probeAi, probeTikTok, 6, 180, onProgress, ct).ConfigureAwait(false);
            found.AddRange(hunted);
        }

        if (found.Count > 0)
        {
            lock (_poolLock)
            {
                _pool = found;
                _activeIndex = 0;
            }
            PoolUpdated?.Invoke(GetPoolSnapshot());
            if (_status.State == GeoProxyState.Running)
                UpdateStatus(GeoProxyState.Running, $"Активен · {found[0].DisplayLabel}");

            return (true, found, $"Найдено {found.Count} рабочих узлов для TikTok (лучший: {found[0].Country} {found[0].LatencyMs} мс).");
        }

        return (false, [], "Не удалось найти живые узлы. Проверьте подключение к интернету или добавьте свой SOCKS5/HTTP прокси.");
    }

    /// <summary>Вручную выбирает конкретный узел из пула как активный.</summary>
    public bool SelectUpstream(string endpointKey)
    {
        lock (_poolLock)
        {
            int idx = _pool.FindIndex(e => string.Equals(e.Key, endpointKey, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
                return false;
            _activeIndex = idx;
        }

        if (_status.State == GeoProxyState.Running)
            UpdateStatus(GeoProxyState.Running, $"Активен · {GetActiveUpstream()?.DisplayLabel}");
        return true;
    }

    private async Task StopInternalAsync()
    {
        _pacManager.RestorePac();

        var sni = Interlocked.Exchange(ref _sniServer, null);
        if (sni is not null)
        {
            try { sni.Dispose(); } catch { }
        }

        if (_pinnedHostsCount > 0 || AiHostsManager.HasManagedBlock())
        {
            _pinnedHostsCount = 0;
            AiHostsManager.ClearHostsEntries();
        }

        var cts = Interlocked.Exchange(ref _runCts, null);
        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }

        var listener = Interlocked.Exchange(ref _listener, null);
        if (listener is not null)
        {
            try { listener.Stop(); } catch { }
        }

        var loop = Interlocked.Exchange(ref _acceptLoop, null);
        if (loop is not null)
        {
            try { await loop.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { break; }
            catch { continue; }

            client.NoDelay = true;
            _ = Task.Run(() => HandleClientAsync(client, ct), CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        Interlocked.Increment(ref _activeConnections);
        try
        {
            using var _clientGuard = client;
            await using var clientStream = client.GetStream();

            var headerBytes = await ReadHttpHeaderBlockAsync(clientStream, ct).ConfigureAwait(false);
            if (headerBytes is null || headerBytes.Length == 0)
                return;

            var headerText = Encoding.ASCII.GetString(headerBytes);
            var lines = headerText.Split(["\r\n"], StringSplitOptions.None);
            if (lines.Length == 0)
                return;

            var reqParts = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (reqParts.Length < 2)
                return;

            var method = reqParts[0].ToUpperInvariant();
            var target = reqParts[1];

            // 1. Отдача PAC-файла для Windows / браузера
            if (method == "GET" && (target.StartsWith("/nebula-geo.pac", StringComparison.OrdinalIgnoreCase)
                || target.StartsWith("/proxy.pac", StringComparison.OrdinalIgnoreCase)
                || target.StartsWith("/wpad.dat", StringComparison.OrdinalIgnoreCase)))
            {
                var pacBytes = Encoding.UTF8.GetBytes(_pacScript);
                var resp = $"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {pacBytes.Length}\r\nCache-Control: no-cache, no-store\r\nConnection: close\r\n\r\n";
                await clientStream.WriteAsync(Encoding.ASCII.GetBytes(resp), ct).ConfigureAwait(false);
                await clientStream.WriteAsync(pacBytes, ct).ConfigureAwait(false);
                await clientStream.FlushAsync(ct).ConfigureAwait(false);
                return;
            }

            Interlocked.Increment(ref _totalRequests);

            // 2. HTTPS CONNECT туннель (основной путь для TikTok, ChatGPT, Spotify в браузере!)
            if (method == "CONNECT")
            {
                ParseHostPort(target, defaultPort: 443, out var host, out int port);
                if (string.IsNullOrEmpty(host))
                    return;

                bool shouldProxy = MatchesActiveDomain(host);
                (TcpClient UpstreamTcp, Stream UpstreamStream)? conn = null;

                if (shouldProxy)
                    conn = await ConnectUpstreamWithFailoverAsync(host, port, ct).ConfigureAwait(false);

                if (conn is null && !shouldProxy)
                {
                    var directTcp = new TcpClient { NoDelay = true };
                    await directTcp.ConnectAsync(host, port, ct).ConfigureAwait(false);
                    conn = (directTcp, directTcp.GetStream());
                }

                if (conn is null)
                {
                    var errResp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
                    await clientStream.WriteAsync(errResp, ct).ConfigureAwait(false);
                    return;
                }

                using (conn.Value.UpstreamTcp)
                await using (conn.Value.UpstreamStream)
                {
                    var okResp = "HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray();
                    await clientStream.WriteAsync(okResp, ct).ConfigureAwait(false);
                    await clientStream.FlushAsync(ct).ConfigureAwait(false);

                    await RelayBidirectionalAsync(clientStream, conn.Value.UpstreamStream, ct).ConfigureAwait(false);
                }

                return;
            }

            // 3. Обычный HTTP-прокси запрос (GET/POST http://host/path HTTP/1.1)
            if (Uri.TryCreate(target, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
            {
                bool shouldProxy = MatchesActiveDomain(uri.Host);
                (TcpClient UpstreamTcp, Stream UpstreamStream)? conn = shouldProxy
                    ? await ConnectUpstreamWithFailoverAsync(uri.Host, uri.Port, ct).ConfigureAwait(false)
                    : null;

                if (conn is null && !shouldProxy)
                {
                    var directTcp = new TcpClient { NoDelay = true };
                    await directTcp.ConnectAsync(uri.Host, uri.Port, ct).ConfigureAwait(false);
                    conn = (directTcp, directTcp.GetStream());
                }

                if (conn is null)
                {
                    var errResp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
                    await clientStream.WriteAsync(errResp, ct).ConfigureAwait(false);
                    return;
                }

                using (conn.Value.UpstreamTcp)
                await using (conn.Value.UpstreamStream)
                {
                    // Переписываем первую строку с absolute-URI на origin-form (/path?query)
                    var pathAndQuery = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
                    var rewritten = new StringBuilder(headerText.Length);
                    rewritten.Append($"{method} {pathAndQuery} HTTP/1.1\r\n");
                    for (int i = 1; i < lines.Length; i++)
                    {
                        if (lines[i].StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase))
                            continue;
                        rewritten.Append(lines[i]).Append("\r\n");
                    }

                    await conn.Value.UpstreamStream.WriteAsync(Encoding.ASCII.GetBytes(rewritten.ToString()), ct).ConfigureAwait(false);
                    await conn.Value.UpstreamStream.FlushAsync(ct).ConfigureAwait(false);
                    await RelayBidirectionalAsync(clientStream, conn.Value.UpstreamStream, ct).ConfigureAwait(false);
                }
            }
        }
        catch
        {
            // Обычные обрывы вкладок браузера игнорируем
        }
        finally
        {
            Interlocked.Decrement(ref _activeConnections);
            if (_status.State == GeoProxyState.Running)
                PublishMetricsSnapshot();
        }
    }

    private Task<(TcpClient UpstreamTcp, Stream UpstreamStream)?> ConnectUpstreamForSniAsync(string host, int port, CancellationToken ct) =>
        ConnectUpstreamWithFailoverAsync(host, port, ct);

    private async Task<(TcpClient, Stream)?> ConnectUpstreamWithFailoverAsync(string host, int port, CancellationToken ct)
    {
        List<GeoProxyEndpoint> snapshot;
        int startIdx;
        lock (_poolLock)
        {
            if (_pool.Count == 0)
                return null;
            snapshot = _pool.ToList();
            startIdx = Math.Clamp(_activeIndex, 0, snapshot.Count - 1);
        }

        int maxTries = Math.Min(3, snapshot.Count);
        for (int attempt = 0; attempt < maxTries; attempt++)
        {
            int idx = (startIdx + attempt) % snapshot.Count;
            var ep = snapshot[idx];
            using var connCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connCts.CancelAfter(TimeSpan.FromSeconds(5));

            try
            {
                var res = await GeoProxyUpstreamConnector.ConnectThroughProxyAsync(ep, host, port, connCts.Token).ConfigureAwait(false);
                if (attempt > 0)
                {
                    lock (_poolLock)
                    {
                        int newIdx = _pool.FindIndex(x => x.Key == ep.Key);
                        if (newIdx >= 0) _activeIndex = newIdx;
                    }
                    Interlocked.Increment(ref _failoversCount);
                    Log(LogLevel.Info, $"Автопереключение гео-узла -> {ep.DisplayLabel}");
                    UpdateStatus(GeoProxyState.Running, $"Активен · {ep.DisplayLabel}");
                }
                return res;
            }
            catch when (!ct.IsCancellationRequested)
            {
                MarkEndpointDegraded(ep.Key);
            }
        }

        MaybeTriggerBackgroundReplenish();
        return null;
    }

    private void MarkEndpointDegraded(string key)
    {
        int aliveCount;
        lock (_poolLock)
        {
            for (int i = 0; i < _pool.Count; i++)
            {
                if (_pool[i].Key == key)
                {
                    _pool[i] = _pool[i] with { IsAlive = false };
                    if (i == _activeIndex)
                    {
                        int nextAlive = _pool.FindIndex(x => x.IsAlive);
                        if (nextAlive >= 0)
                            _activeIndex = nextAlive;
                    }
                    break;
                }
            }
            aliveCount = _pool.Count(x => x.IsAlive);
        }

        if (aliveCount <= 1)
            MaybeTriggerBackgroundReplenish();
    }

    private void MaybeTriggerBackgroundReplenish()
    {
        if (!_activeSettings.EnableAutoFreeProxyHunt || _runCts is null || _runCts.IsCancellationRequested)
            return;
        if (Interlocked.CompareExchange(ref _replenishing, 1, 0) != 0)
            return;

        _ = Task.Run(async () =>
        {
            try
            {
                bool probeAi = GeoServicePacks.HasAnyAiPackEnabled(_activeSettings);
                bool probeTikTok = GeoServicePacks.HasTikTokEnabled(_activeSettings);
                Log(LogLevel.Info, "Фоновое пополнение пула зарубежных узлов AI / TikTok…");
                var fresh = await _hunter.HuntLiveNodesAsync(probeAi, probeTikTok, 5, 140, null, _runCts.Token).ConfigureAwait(false);
                if (fresh.Count > 0)
                {
                    lock (_poolLock)
                    {
                        var customAlive = _pool.Where(x => x.IsCustom && x.IsAlive).ToList();
                        _pool = [.. customAlive, .. fresh];
                        _activeIndex = 0;
                    }
                    PoolUpdated?.Invoke(GetPoolSnapshot());
                    UpdateStatus(GeoProxyState.Running, $"Активен · {GetActiveUpstream()?.DisplayLabel}");
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _replenishing, 0);
            }
        });
    }

    private async Task RelayBidirectionalAsync(Stream a, Stream b, CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var t1 = CopyWithCountAsync(a, b, linked.Token);
        var t2 = CopyWithCountAsync(b, a, linked.Token);
        await Task.WhenAny(t1, t2).ConfigureAwait(false);
        linked.Cancel();
        try { await Task.WhenAll(t1, t2).ConfigureAwait(false); } catch { }
    }

    private async Task CopyWithCountAsync(Stream src, Stream dst, CancellationToken ct)
    {
        var buf = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            int n;
            while ((n = await src.ReadAsync(buf.AsMemory(0, buf.Length), ct).ConfigureAwait(false)) > 0)
            {
                await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                Interlocked.Add(ref _bytesTransferred, n);
            }
        }
        catch { }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static async Task<byte[]?> ReadHttpHeaderBlockAsync(Stream stream, CancellationToken ct)
    {
        var buf = new byte[8192];
        int total = 0;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(10));

        while (total < buf.Length)
        {
            int n = await stream.ReadAsync(buf.AsMemory(total, 1), timeoutCts.Token).ConfigureAwait(false);
            if (n == 0)
                return null;
            total += n;
            if (total >= 4
                && buf[total - 4] == '\r' && buf[total - 3] == '\n'
                && buf[total - 2] == '\r' && buf[total - 1] == '\n')
            {
                return buf[..total];
            }
        }

        return null;
    }

    private bool MatchesActiveDomain(string host)
    {
        var lower = host.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var d in _activeDomains)
        {
            if (lower.Equals(d, StringComparison.Ordinal))
                return true;
            if (lower.Length > d.Length + 1 && lower.EndsWith(d, StringComparison.Ordinal) && lower[lower.Length - d.Length - 1] == '.')
                return true;
        }
        return false;
    }

    private static void ParseHostPort(string raw, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;
        if (string.IsNullOrWhiteSpace(raw))
            return;

        int colon = raw.LastIndexOf(':');
        if (colon > 0 && int.TryParse(raw[(colon + 1)..], out int parsedPort) && parsedPort is >= 1 and <= 65535)
        {
            host = raw[..colon].Trim().Trim('[', ']');
            port = parsedPort;
        }
        else
        {
            host = raw.Trim().Trim('[', ']');
        }
    }

    private static List<GeoProxyEndpoint> ParseCustomUpstreams(string? raw)
    {
        var list = new List<GeoProxyEndpoint>();
        if (string.IsNullOrWhiteSpace(raw))
            return list;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in raw.Split(['\r', '\n', ','], StringSplitOptions.RemoveEmptyEntries))
        {
            if (GeoProxyEndpoint.TryParse(line, out var ep, UpstreamProxyScheme.Socks5, "СВОЙ", isCustom: true)
                && ep is not null && seen.Add(ep.Key))
            {
                list.Add(ep);
            }
        }
        return list;
    }

    private static async Task<List<GeoProxyEndpoint>> ProbeCustomNodesAsync(List<GeoProxyEndpoint> nodes, bool probeAi, CancellationToken ct)
    {
        string target = probeAi ? "gemini.google.com" : "www.tiktok.com";
        var results = await Task.WhenAll(nodes.Select(async ep =>
        {
            var (ok, ms, _) = await GeoProxyUpstreamConnector.ProbeHostTlsAsync(ep, target, "/robots.txt", TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            return ok ? ep with { LatencyMs = ms, IsAlive = true, VerifiedTag = "Свой ✓" } : null;
        })).ConfigureAwait(false);

        return results.Where(r => r is not null).Cast<GeoProxyEndpoint>().OrderBy(r => r.LatencyMs).ToList();
    }

    private GeoProxyEndpoint? GetActiveUpstream()
    {
        lock (_poolLock)
        {
            if (_pool.Count == 0) return null;
            return _pool[Math.Clamp(_activeIndex, 0, _pool.Count - 1)];
        }
    }

    private void UpdateStatus(GeoProxyState state, string text, string? lastError = null)
    {
        int healthy;
        GeoProxyEndpoint? active;
        lock (_poolLock)
        {
            healthy = _pool.Count(x => x.IsAlive);
            active = _pool.Count > 0 ? _pool[Math.Clamp(_activeIndex, 0, _pool.Count - 1)] : null;
        }

        _status = new GeoProxyStatus(
            state,
            text,
            _activeSettings.LocalPort,
            _pacManager.IsApplied,
            _sniServer is { IsRunning: true },
            _pinnedHostsCount,
            active,
            healthy,
            Volatile.Read(ref _activeConnections),
            Interlocked.Read(ref _totalRequests),
            Interlocked.Read(ref _failoversCount),
            Interlocked.Read(ref _bytesTransferred),
            lastError);
        StatusChanged?.Invoke(_status);
    }

    private void PublishMetricsSnapshot() => UpdateStatus(_status.State, _status.StatusText, _status.LastError);

    private void Log(LogLevel level, string message) => _log?.Invoke(level, "TikTokGeo", message);

    public void Dispose()
    {
        try { StopInternalAsync().GetAwaiter().GetResult(); } catch { }
        _lifecycleLock.Dispose();
    }
}
