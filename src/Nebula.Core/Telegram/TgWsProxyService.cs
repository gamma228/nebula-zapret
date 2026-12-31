using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using Nebula.Core.Engine;
using Nebula.Core.Models;

namespace Nebula.Core.Telegram;

/// <summary>Текущее состояние Telegram WS Proxy.</summary>
public enum TgProxyState
{
    Stopped,
    Starting,
    Running,
    Stopping,
    Faulted
}

/// <summary>Снимок состояния и телеметрии Telegram WS Proxy.</summary>
public sealed record TgProxyStatusSnapshot(
    TgProxyState State,
    string ListenHost,
    int ListenPort,
    string ProxyLink,
    DateTimeOffset? StartedAt,
    int ActiveConnections,
    long TotalConnections,
    long WsConnections,
    long FrontingConnections,
    long CfProxyConnections,
    long H2MediaConnections,
    long H2MediaRequests,
    long TcpFallbackConnections,
    long PoolHits,
    long PoolMisses,
    long BadHandshakes,
    long BytesUp,
    long BytesDown,
    string LastRouteSummary,
    string? ErrorMessage = null)
{
    public static TgProxyStatusSnapshot Idle(string host, int port, string link) => new(
        TgProxyState.Stopped,
        host,
        port,
        link,
        null,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        "Остановлен");
}

/// <summary>Результат проверки доступности одного дата-центра Telegram (DC1–DC5).</summary>
public sealed record TelegramDcProbeResult(
    int DcId,
    string Location,
    string TargetIp,
    bool DirectWsOk,
    long? DirectWsMs,
    bool FrontingWsOk,
    long? FrontingWsMs,
    bool CfProxyOk,
    long? CfProxyMs,
    string BestRoute)
{
    public bool AnyOk => DirectWsOk || FrontingWsOk || CfProxyOk;
}

/// <summary>
/// Встроенный нативный MTProto → WebSocket прокси-сервер Nebula для Telegram.
/// Работает на .NET 9 без внешних зависимостей, поддерживает пул прогретых WS-соединений,
/// Domain Fronting, Cloudflare Worker / CF Proxy fallback и прямой TCP fallback.
/// </summary>
public sealed class TgWsProxyService : IDisposable
{
    private const int SocketBufferSize = 512 * 1024;
    private static readonly TimeSpan WsPoolMaxAge = TimeSpan.FromSeconds(115);
    private static readonly TimeSpan CfTimeoutCooldown = TimeSpan.FromSeconds(30);
    private static readonly double[] CfConnectTimeoutsSec = [2.5, 2.5, 4.0, 5.0, 8.0];

    private readonly Action<LogLevel, string, string> _log;
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private CfH2MediaBridge? _h2Media;

    private CancellationTokenSource? _runCts;
    private TcpListener? _listener;
    private Task? _acceptLoopTask;
    private Task? _poolMaintTask;
    private Task? _cfRefreshTask;

    private TelegramProxySettings _activeSettings = new();
    private byte[] _secretBytes = [];
    private Dictionary<int, string> _dcRedirects = new();
    private List<string> _cfWorkerDomains = [];
    private readonly CfDomainBalancer _cfBalancer = new();

    private readonly ConcurrentDictionary<(int Dc, bool IsMedia, bool IsTest), ConcurrentQueue<PooledWs>> _wsPool = new();
    private readonly ConcurrentDictionary<(int Dc, bool IsMedia, bool IsTest), byte> _wsRefilling = new();
    private readonly ConcurrentDictionary<(int Dc, bool IsMedia, bool IsTest), DateTimeOffset> _wsRetryAfter = new();
    private readonly ConcurrentDictionary<(int Dc, bool IsMedia, bool IsTest), int> _wsFailures = new();
    private readonly ConcurrentDictionary<(string Domain, bool UseTls), DateTimeOffset> _cfCooldownUntil = new();
    private readonly ConcurrentDictionary<(string Ip, int Port), DateTimeOffset> _tcpRetryAfter = new();
    private readonly ConcurrentDictionary<(string Ip, int Port), int> _tcpFailures = new();

    // По умолчанию начинаем с Domain Fronting (в РФ SNI=sprinthost.ru работает в ~9× быстрее, чем открытый web.telegram.org!)
    private volatile bool _tryFrontingFirst = true;
    private volatile bool _disposed;
    private long _cfTlsWins;
    private long _cfPlainWins;
    private long _cfTlsCooldownUntilUtcTicks;

    private TgProxyState _state = TgProxyState.Stopped;
    private DateTimeOffset? _startedAt;
    private string? _lastError;
    private int _boundPort;
    private string _boundHost = "127.0.0.1";
    private string _lastRouteSummary = "Остановлен";

    private int _activeConnections;
    private long _totalConnections;
    private long _wsConnections;
    private long _frontingConnections;
    private long _cfProxyConnections;
    private long _h2MediaConnections;
    private long _tcpFallbackConnections;
    private long _poolHits;
    private long _poolMisses;
    private long _badHandshakes;
    private long _bytesUp;
    private long _bytesDown;

    public TgProxyStatusSnapshot CurrentStatus => BuildSnapshot();
    public event Action<TgProxyStatusSnapshot>? StatusChanged;

    public TgWsProxyService(Action<LogLevel, string, string>? logCallback = null)
    {
        _log = logCallback ?? ((_, _, _) => { });
    }

    public async Task<(bool Ok, string Message)> StartAsync(TelegramProxySettings settings, CancellationToken ct = default)
    {
        await _lifecycleLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await StopInternalAsync().ConfigureAwait(false);

            settings.EnsureValidDefaults();
            if (!MtProtoProtocol.TryParseSecret(settings.Secret, out var secretBytes))
            {
                settings.Secret = MtProtoProtocol.GenerateRandomSecretHex();
                MtProtoProtocol.TryParseSecret(settings.Secret, out secretBytes);
            }

            _activeSettings = settings.Clone();
            _secretBytes = secretBytes;
            _dcRedirects = MtProtoProtocol.ParseDcRedirects(settings.DcRedirects);
            _cfWorkerDomains = MtProtoProtocol.ParseDomainList(settings.CfWorkerDomains);

            var userCfDomains = MtProtoProtocol.ParseDomainList(settings.CfProxyCustomDomains);
            _cfBalancer.UpdateDomains(userCfDomains.Count > 0 ? userCfDomains : MtProtoProtocol.DefaultCfProxyDomains);

            _h2Media = new CfH2MediaBridge(_log, OnCfTlsGloballyBlocked);
            ResetMetricsAndBackoffs();
            _state = TgProxyState.Starting;
            _lastError = null;
            _boundHost = settings.AllowLanAccess ? "0.0.0.0" : "127.0.0.1";
            _boundPort = settings.Port;
            EmitStatus();

            var bindAddress = settings.AllowLanAccess ? IPAddress.Any : IPAddress.Loopback;
            var listener = new TcpListener(bindAddress, settings.Port);
            listener.Server.NoDelay = true;
            listener.Start(backlog: 128);

            _listener = listener;
            _boundPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            _runCts = new CancellationTokenSource();
            var runToken = _runCts.Token;

            _state = TgProxyState.Running;
            _startedAt = DateTimeOffset.Now;
            _lastRouteSummary = _activeSettings.EnableCfH2Media && _activeSettings.EnableCfProxyFallback && !_activeSettings.DisableCfTls
                ? $"Чаты: Fronting WS · Медиа: HTTP/2 CF (DC1–DC5)"
                : (_dcRedirects.Count > 0
                    ? $"WS Pool ({string.Join(", ", _dcRedirects.Keys.Order().Select(d => $"DC{d}"))}) + CF Fallback"
                    : "CF Proxy / Direct Fallback");

            _acceptLoopTask = Task.Run(() => AcceptLoopAsync(listener, runToken), CancellationToken.None);
            _poolMaintTask = Task.Run(() => PoolMaintenanceLoopAsync(runToken), CancellationToken.None);

            if (userCfDomains.Count == 0 && settings.EnableCfProxyFallback)
                _cfRefreshTask = Task.Run(() => RefreshCfDomainsLoopAsync(runToken), CancellationToken.None);

            // Прогрев WS-пула в фоне
            _ = Task.Run(() => WarmupPoolsInternalAsync(runToken), CancellationToken.None);

            EmitStatus();

            var link = MtProtoProtocol.BuildTelegramProxyLink(_boundHost, _boundPort, _activeSettings.Secret);
            _log(LogLevel.Info, "TG-Proxy",
                $"Telegram WS Proxy запущен на {_boundHost}:{_boundPort} · Ссылка: {link}");
            return (true, $"Telegram WS Proxy запущен ({_boundHost}:{_boundPort}).");
        }
        catch (SocketException sex)
        {
            _state = TgProxyState.Faulted;
            _lastError = $"Порт {settings.Port} занят или недоступен: {sex.Message}";
            EmitStatus();
            _log(LogLevel.Error, "TG-Proxy", _lastError);
            return (false, _lastError);
        }
        catch (Exception ex)
        {
            _state = TgProxyState.Faulted;
            _lastError = ex.GetBaseException().Message;
            EmitStatus();
            _log(LogLevel.Error, "TG-Proxy", $"Ошибка запуска Telegram WS Proxy: {_lastError}");
            return (false, $"Ошибка запуска TG Proxy: {_lastError}");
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
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async Task<(bool Ok, string Message)> RestartAsync(TelegramProxySettings settings)
    {
        await StopAsync().ConfigureAwait(false);
        return await StartAsync(settings).ConfigureAwait(false);
    }

    /// <summary>Вызывается Nebula Sentinel после выхода ПК из сна или смены сети: сбрасывает протухшие сокеты и заново прогревает пул.</summary>
    public async Task RefreshAfterNetworkChangeAsync()
    {
        if (_state != TgProxyState.Running || _runCts is null || _runCts.IsCancellationRequested)
            return;

        _log(LogLevel.Info, "TG-Proxy", "Nebula Sentinel: перепрогрев WebSocket-пула и HTTP/2-линий после смены сети/сна.");
        ClearWsPools();
        var oldH2 = Interlocked.Exchange(ref _h2Media, new CfH2MediaBridge(_log, OnCfTlsGloballyBlocked));
        try { oldH2?.Dispose(); } catch { }
        Interlocked.Exchange(ref _cfTlsWins, 0);
        Interlocked.Exchange(ref _cfPlainWins, 0);
        Interlocked.Exchange(ref _cfTlsCooldownUntilUtcTicks, 0);
        _cfCooldownUntil.Clear();
        _tcpRetryAfter.Clear();
        _tcpFailures.Clear();
        _wsRetryAfter.Clear();
        _wsFailures.Clear();

        await WarmupPoolsInternalAsync(_runCts.Token).ConfigureAwait(false);
    }

    /// <summary>
    /// Фирменный радар Nebula: проверяет доступность и задержку WS (Direct, Domain Fronting и CF Proxy)
    /// для всех 5 основных дата-центров Telegram (DC1–DC5).
    /// </summary>
    public async Task<IReadOnlyList<TelegramDcProbeResult>> ProbeTelegramDcsAsync(
        TelegramProxySettings settings,
        CancellationToken ct = default)
    {
        var redirects = MtProtoProtocol.ParseDcRedirects(settings.DcRedirects);
        var frontingSni = string.IsNullOrWhiteSpace(settings.FrontingSni) ? "sprinthost.ru" : settings.FrontingSni.Trim();
        var cfDomains = MtProtoProtocol.ParseDomainList(settings.CfProxyCustomDomains);
        if (cfDomains.Count == 0)
            cfDomains = [.. MtProtoProtocol.DefaultCfProxyDomains];
        var sampleCfDomain = cfDomains.FirstOrDefault();

        var tasks = new[] { 1, 2, 3, 4, 5 }.Select(async dc =>
        {
            var targetIp = redirects.TryGetValue(dc, out var redirIp)
                ? redirIp
                : MtProtoProtocol.DcDefaultIps[dc];
            var domain = $"kws{dc}.web.telegram.org";

            var directTask = ProbeSingleWsAsync(targetIp, domain, sni: null, secure: true, ct);
            var frontingTask = ProbeSingleWsAsync(targetIp, domain, sni: frontingSni, secure: true, ct);
            var cfTask = !string.IsNullOrEmpty(sampleCfDomain) && settings.EnableCfProxyFallback
                ? ProbeCfWsWithHttpFallbackAsync($"kws{dc}.{sampleCfDomain}", !settings.DisableCfTls, ct)
                : Task.FromResult<(bool Ok, long? Ms, bool UsedTls)>((false, null, false));

            await Task.WhenAll(directTask, frontingTask, cfTask).ConfigureAwait(false);

            var direct = await directTask;
            var fronting = await frontingTask;
            var cf = await cfTask;

            string best;
            if (direct.Ok && fronting.Ok)
                best = direct.Ms <= fronting.Ms ? $"Прямой WS ({direct.Ms} мс)" : $"Fronting ({fronting.Ms} мс)";
            else if (fronting.Ok)
                best = $"Domain Fronting ({fronting.Ms} мс)";
            else if (direct.Ok)
                best = $"Прямой WS ({direct.Ms} мс)";
            else if (cf.Ok)
                best = cf.UsedTls ? $"CF Proxy TLS ({cf.Ms} мс)" : $"CF Proxy HTTP ({cf.Ms} мс)";
            else
                best = "Недоступен (нужен CF Worker / DPI)";

            return new TelegramDcProbeResult(
                dc,
                MtProtoProtocol.DcLocations[dc],
                targetIp,
                direct.Ok,
                direct.Ms,
                fronting.Ok,
                fronting.Ms,
                cf.Ok,
                cf.Ms,
                best);
        });

        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        return results.OrderBy(r => r.DcId).ToArray();
    }

    private static async Task<(bool Ok, long? Ms, bool UsedTls)> ProbeCfWsWithHttpFallbackAsync(
        string host,
        bool tryTlsFirst,
        CancellationToken ct)
    {
        if (tryTlsFirst)
        {
            var tls = await ProbeSingleWsAsync(host, host, sni: null, secure: true, ct, timeoutSec: 2.5).ConfigureAwait(false);
            if (tls.Ok)
                return (true, tls.Ms, true);
        }

        var plain = await ProbeSingleWsAsync(host, host, sni: null, secure: false, ct, timeoutSec: 3.5).ConfigureAwait(false);
        return (plain.Ok, plain.Ms, false);
    }

    private static async Task<(bool Ok, long? Ms)> ProbeSingleWsAsync(
        string connectHost,
        string httpHost,
        string? sni,
        bool secure,
        CancellationToken ct,
        double timeoutSec = 4.5)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            await using var ws = await RawWebSocketClient.ConnectAsync(
                connectHost,
                httpHost,
                MtProtoProtocol.WsPath,
                sni: sni,
                secure: secure,
                timeout: TimeSpan.FromSeconds(timeoutSec),
                ct: ct).ConfigureAwait(false);
            sw.Stop();
            return (true, sw.ElapsedMilliseconds);
        }
        catch
        {
            return (false, null);
        }
    }

    private void OnCfTlsGloballyBlocked()
    {
        // Временный cooldown на 45с (НИКОГДА не залипаем навечно на порту 80 — после 45с снова пробуем быстрый TLS:443 / HTTP/2!)
        Interlocked.Exchange(ref _cfTlsCooldownUntilUtcTicks, (DateTimeOffset.UtcNow + TimeSpan.FromSeconds(45)).UtcTicks);
    }

    private bool IsCfTlsInGlobalCooldown =>
        DateTimeOffset.UtcNow.UtcTicks < Interlocked.Read(ref _cfTlsCooldownUntilUtcTicks);

    private async Task StopInternalAsync()
    {
        if (_state == TgProxyState.Stopped && _listener is null)
            return;

        _state = TgProxyState.Stopping;
        EmitStatus();

        try { _runCts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        _listener = null;

        var waitTasks = new[] { _acceptLoopTask, _poolMaintTask, _cfRefreshTask }
            .Where(t => t is not null)
            .Cast<Task>()
            .ToArray();

        if (waitTasks.Length > 0)
        {
            try
            {
                await Task.WhenAny(Task.WhenAll(waitTasks), Task.Delay(1500)).ConfigureAwait(false);
            }
            catch
            {
                // Завершение цикла
            }
        }

        ClearWsPools();
        var oldH2 = Interlocked.Exchange(ref _h2Media, null);
        try { oldH2?.Dispose(); } catch { }
        try { _runCts?.Dispose(); } catch { }
        _runCts = null;
        _acceptLoopTask = null;
        _poolMaintTask = null;
        _cfRefreshTask = null;
        _startedAt = null;
        _state = TgProxyState.Stopped;
        _lastRouteSummary = "Остановлен";
        EmitStatus();
        _log(LogLevel.Info, "TG-Proxy", "Telegram WS Proxy остановлен.");
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException) when (ct.IsCancellationRequested)
                {
                    break;
                }

                _ = Task.Run(() => HandleClientAsync(client, ct), CancellationToken.None);
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _state = TgProxyState.Faulted;
            _lastError = ex.GetBaseException().Message;
            EmitStatus();
            _log(LogLevel.Error, "TG-Proxy", $"Слушатель остановился с ошибкой: {_lastError}");
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        Interlocked.Increment(ref _totalConnections);
        Interlocked.Increment(ref _activeConnections);
        EmitStatus();

        string label = client.Client.RemoteEndPoint?.ToString() ?? "?";
        try
        {
            client.NoDelay = true;
            try
            {
                client.ReceiveBufferSize = SocketBufferSize;
                client.SendBufferSize = SocketBufferSize;
            }
            catch
            {
                // Игнорируем ограничения ОС
            }

            using var netStream = client.GetStream();
            var handshake = new byte[MtProtoProtocol.HandshakeLength];

            using (var initTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                initTimeout.CancelAfter(TimeSpan.FromSeconds(10));
                if (!await TryReadExactAsync(netStream, handshake, initTimeout.Token).ConfigureAwait(false))
                    return;
            }

            var parsed = MtProtoProtocol.TryParseClientHandshake(handshake, _secretBytes, _activeSettings.ForceTestDc);
            if (parsed is null)
            {
                Interlocked.Increment(ref _badHandshakes);
                EmitStatus();
                _log(LogLevel.Warning, "TG-Proxy", $"[{label}] Неверный MTProto handshake (проверьте Secret в Telegram).");
                return;
            }

            short dcIdx = (short)(parsed.IsMedia ? -parsed.DcId : parsed.DcId);
            var relayInit = MtProtoProtocol.GenerateRelayInit(parsed.ProtoTag, dcIdx);
            using var crypto = MtProtoProtocol.BuildCryptoContext(parsed.ClientDecPrekeyAndIv, _secretBytes, relayInit);
            var splitter = new MtProtoMsgSplitter(parsed.ProtoInt);

            string dcTag = $"DC{parsed.DcId}{(parsed.IsMedia ? "m" : "")}{(parsed.IsTestDc ? "t" : "")}";

            // Для МЕДИА (фото, гс, кружочки, видео, файлы) оптимальный порядок:
            //   1) Пользовательский CF Worker (если задан)
            //   2) Нативный HTTP/2 Media-ускоритель v2 (Cloudflare /api по TLS:443 с Replay/Poll — работает для всех DC1–DC5,
            //      запретка автоматически обходит kws*.co.uk:443, cooldown 45с без вечного залипания на 80 порту!)
            //   3) Прогретый прямой Fronting/Direct WS (149.154.167.220:443 для DC2m/DC4m — надёжный TLS:443 без обрывов 80 порта!)
            //   4) CF Proxy WebSocket (/apiws — TLS:443 первым, HTTP:80 только как временный резерв) -> Direct TCP
            if (parsed.IsMedia)
            {
                var h2 = Volatile.Read(ref _h2Media);

                // 0a. Если задан свой CF Worker — пробуем его первым
                if (_cfWorkerDomains.Count > 0
                    && (parsed.IsTestDc ? MtProtoProtocol.DcTestIps : MtProtoProtocol.DcDefaultIps).TryGetValue(parsed.DcId, out var workerDst))
                {
                    var workerWs = await ConnectCfWorkerAsync(parsed.DcId, workerDst, ct).ConfigureAwait(false);
                    if (workerWs is not null)
                    {
                        Interlocked.Increment(ref _cfProxyConnections);
                        _lastRouteSummary = $"{dcTag} → CF Worker";
                        EmitStatus();
                        await using (workerWs.ConfigureAwait(false))
                        {
                            await workerWs.SendBinaryAsync(relayInit, ct).ConfigureAwait(false);
                            await BridgeWsAsync(netStream, workerWs, crypto, splitter: null, ct).ConfigureAwait(false);
                        }
                        return;
                    }
                }

                // 0b. HTTP/2 Media-ускоритель (с Replay/Poll-восстановлением и ротацией слотов)
                if (h2 is not null
                    && _activeSettings.EnableCfH2Media
                    && _activeSettings.EnableCfProxyFallback
                    && !_activeSettings.DisableCfTls
                    && !parsed.IsTestDc)
                {
                    var h2Domain = await h2.AcquireReadyDomainAsync(
                        parsed.DcId, _cfBalancer.GetCandidateDomains(parsed.DcId), ct).ConfigureAwait(false);
                    if (!string.IsNullOrEmpty(h2Domain))
                    {
                        _cfBalancer.PinDomainForDc(parsed.DcId, h2Domain);
                        Interlocked.Increment(ref _h2MediaConnections);
                        Interlocked.Increment(ref _cfProxyConnections);
                        _lastRouteSummary = $"{dcTag} → HTTP/2 Media ({h2Domain})";
                        EmitStatus();

                        await h2.BridgeChannelAsync(
                            netStream,
                            crypto,
                            parsed.ProtoInt,
                            parsed.DcId,
                            h2Domain,
                            () => _cfBalancer.GetCandidateDomains(parsed.DcId),
                            up => Interlocked.Add(ref _bytesUp, up),
                            down => Interlocked.Add(ref _bytesDown, down),
                            ct).ConfigureAwait(false);
                        return;
                    }
                }

                // 0c. Если H2 временно недоступен — для DC2m/DC4m сразу берём прогретый Fronting WS (TLS:443),
                // т.к. он намного стабильнее незашифрованного порта 80 на провайдерах РФ!
                var mediaWs = await AcquireDirectWsAsync(parsed.DcId, isMedia: true, parsed.IsTestDc, ct).ConfigureAwait(false);
                if (mediaWs is not null)
                {
                    Interlocked.Increment(ref _wsConnections);
                    _lastRouteSummary = $"{dcTag} → {(_tryFrontingFirst ? "Fronting WS" : "Direct WS")}";
                    EmitStatus();

                    await using (mediaWs.ConfigureAwait(false))
                    {
                        await mediaWs.SendBinaryAsync(relayInit, ct).ConfigureAwait(false);
                        await BridgeWsAsync(netStream, mediaWs, crypto, splitter, ct).ConfigureAwait(false);
                    }
                    return;
                }

                // 0d. CF Proxy WebSocket (/apiws) — TLS:443 первым, HTTP:80 только на время cooldown
                if (_activeSettings.EnableCfProxyFallback && !parsed.IsTestDc)
                {
                    var cfResult = await ConnectCfProxyAsync(parsed.DcId, ct).ConfigureAwait(false);
                    if (cfResult is { } cf)
                    {
                        _cfBalancer.PinDomainForDc(parsed.DcId, cf.BaseDomain);
                        Interlocked.Increment(ref _cfProxyConnections);
                        _lastRouteSummary = $"{dcTag} → CF Proxy ({(cf.UsedTls ? "TLS" : "HTTP")})";
                        EmitStatus();

                        await using (cf.Socket.ConfigureAwait(false))
                        {
                            await cf.Socket.SendBinaryAsync(relayInit, ct).ConfigureAwait(false);
                            await BridgeWsAsync(netStream, cf.Socket, crypto, splitter, ct, watchMediaTlsStall: cf.UsedTls).ConfigureAwait(false);
                        }
                        return;
                    }
                }
            }

            // 1. Попытка взять прогретое прямое WS-соединение из пула (для чатов — первым; для медиа — если CF выключен/недоступен)
            var ws = await AcquireDirectWsAsync(parsed.DcId, parsed.IsMedia, parsed.IsTestDc, ct).ConfigureAwait(false);
            if (ws is not null)
            {
                Interlocked.Increment(ref _wsConnections);
                _lastRouteSummary = $"{dcTag} → {(_tryFrontingFirst ? "Fronting WS" : "Direct WS")}";
                EmitStatus();

                await using (ws.ConfigureAwait(false))
                {
                    await ws.SendBinaryAsync(relayInit, ct).ConfigureAwait(false);
                    await BridgeWsAsync(netStream, ws, crypto, splitter, ct).ConfigureAwait(false);
                }

                return;
            }

            // 2. Fallback: Cloudflare Worker -> CF Proxy -> Direct TCP
            var fallbackDone = await ExecuteFallbackChainAsync(
                netStream, relayInit, label, dcTag, parsed, crypto, splitter, ct).ConfigureAwait(false);

            if (!fallbackDone)
                _log(LogLevel.Warning, "TG-Proxy", $"[{label}] {dcTag}: не удалось установить ни один маршрут (H2 / WS / CF / TCP).");
        }
        catch (OperationCanceledException)
        {
            // Остановка сервера
        }
        catch (IOException)
        {
            // Штатный разрыв соединения
        }
        catch (SocketException)
        {
            // Штатный сброс сокета
        }
        catch (Exception ex)
        {
            _log(LogLevel.Warning, "TG-Proxy", $"[{label}] Ошибка соединения: {ex.GetBaseException().Message}");
        }
        finally
        {
            try { client.Close(); } catch { }
            Interlocked.Decrement(ref _activeConnections);
            EmitStatus();
        }
    }

    private async Task<RawWebSocketClient?> AcquireDirectWsAsync(int dc, bool isMedia, bool isTestDc, CancellationToken ct)
    {
        if (!_dcRedirects.TryGetValue(dc, out var targetIp) || string.IsNullOrWhiteSpace(targetIp))
            return null;

        var key = (dc, isMedia, isTestDc);
        var domains = MtProtoProtocol.GetWsDomains(dc, isMedia);
        var path = isTestDc ? MtProtoProtocol.WsPathTest : MtProtoProtocol.WsPath;

        if (_activeSettings.PoolSize > 0)
        {
            var queue = _wsPool.GetOrAdd(key, _ => new ConcurrentQueue<PooledWs>());
            var now = DateTimeOffset.UtcNow;

            while (queue.TryDequeue(out var pooled))
            {
                if (now - pooled.CreatedAt < WsPoolMaxAge && !pooled.Socket.IsClosed)
                {
                    Interlocked.Increment(ref _poolHits);
                    SchedulePoolRefill(key, targetIp, domains, path, ct);
                    return pooled.Socket;
                }

                _ = QuietCloseAsync(pooled.Socket);
            }

            Interlocked.Increment(ref _poolMisses);
            SchedulePoolRefill(key, targetIp, domains, path, ct);
        }

        // Если пул был пуст: для медиа не блокируем поток на 20+ секунд — сразу отдаём в быстрый CF Proxy fallback!
        if (isMedia && _activeSettings.EnableCfProxyFallback && !isTestDc)
            return null;

        if (_wsRetryAfter.TryGetValue(key, out var retryAt) && DateTimeOffset.UtcNow < retryAt)
            return null;

        return await ConnectDirectWsOneAsync(targetIp, domains, path, ct).ConfigureAwait(false);
    }

    private async Task<RawWebSocketClient?> ConnectDirectWsOneAsync(
        string targetIp,
        IReadOnlyList<string> domains,
        string path,
        CancellationToken ct)
    {
        var frontingSni = string.IsNullOrWhiteSpace(_activeSettings.FrontingSni)
            ? "sprinthost.ru"
            : _activeSettings.FrontingSni.Trim();

        bool[] modes = _tryFrontingFirst ? [true, false] : [false, true];
        foreach (var domain in domains)
        {
            foreach (bool fronted in modes)
            {
                try
                {
                    var ws = await RawWebSocketClient.ConnectAsync(
                        targetIp,
                        domain,
                        path,
                        sni: fronted ? frontingSni : null,
                        secure: true,
                        bufferSize: SocketBufferSize,
                        timeout: TimeSpan.FromSeconds(fronted ? 3.5 : 4.5),
                        ct: ct).ConfigureAwait(false);

                    _tryFrontingFirst = fronted;
                    if (fronted)
                        Interlocked.Increment(ref _frontingConnections);
                    return ws;
                }
                catch
                {
                    if (ct.IsCancellationRequested)
                        return null;
                }
            }
        }

        return null;
    }

    private async Task<bool> ExecuteFallbackChainAsync(
        NetworkStream clientStream,
        byte[] relayInit,
        string label,
        string dcTag,
        ParsedClientHandshake parsed,
        MtProtoCryptoContext crypto,
        MtProtoMsgSplitter splitter,
        CancellationToken ct)
    {
        var ipTable = parsed.IsTestDc ? MtProtoProtocol.DcTestIps : MtProtoProtocol.DcDefaultIps;
        ipTable.TryGetValue(parsed.DcId, out var fallbackIp);

        // 2a. Custom Cloudflare Worker
        if (_cfWorkerDomains.Count > 0 && !string.IsNullOrEmpty(fallbackIp))
        {
            var workerWs = await ConnectCfWorkerAsync(parsed.DcId, fallbackIp, ct).ConfigureAwait(false);
            if (workerWs is not null)
            {
                Interlocked.Increment(ref _cfProxyConnections);
                _lastRouteSummary = $"{dcTag} → CF Worker";
                EmitStatus();
                await using (workerWs.ConfigureAwait(false))
                {
                    await workerWs.SendBinaryAsync(relayInit, ct).ConfigureAwait(false);
                    await BridgeWsAsync(clientStream, workerWs, crypto, splitter: null, ct).ConfigureAwait(false);
                }

                return true;
            }
        }

        // 2b. CF Proxy Domain Pool
        if (_activeSettings.EnableCfProxyFallback && !parsed.IsTestDc)
        {
            var cfResult = await ConnectCfProxyAsync(parsed.DcId, ct).ConfigureAwait(false);
            if (cfResult is { } cf)
            {
                _cfBalancer.PinDomainForDc(parsed.DcId, cf.BaseDomain);
                Interlocked.Increment(ref _cfProxyConnections);
                _lastRouteSummary = $"{dcTag} → CF Proxy ({(cf.UsedTls ? "TLS" : "HTTP")})";
                EmitStatus();

                await using (cf.Socket.ConfigureAwait(false))
                {
                    await cf.Socket.SendBinaryAsync(relayInit, ct).ConfigureAwait(false);
                    await BridgeWsAsync(clientStream, cf.Socket, crypto, splitter, ct).ConfigureAwait(false);
                }

                return true;
            }
        }

        // 2c. Direct TCP Fallback to official Telegram DC IP
        if (!string.IsNullOrEmpty(fallbackIp))
        {
            var tcpKey = (fallbackIp, 443);
            if (_tcpRetryAfter.TryGetValue(tcpKey, out var retryAt) && DateTimeOffset.UtcNow < retryAt)
                return false;

            TcpClient? remote = null;
            try
            {
                remote = new TcpClient { NoDelay = true };
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connectCts.CancelAfter(TimeSpan.FromSeconds(8));
                await remote.ConnectAsync(fallbackIp, 443, connectCts.Token).ConfigureAwait(false);

                using var remoteStream = remote.GetStream();
                await remoteStream.WriteAsync(relayInit, connectCts.Token).ConfigureAwait(false);
                await remoteStream.FlushAsync(connectCts.Token).ConfigureAwait(false);

                _tcpFailures.TryRemove(tcpKey, out _);
                _tcpRetryAfter.TryRemove(tcpKey, out _);
                Interlocked.Increment(ref _tcpFallbackConnections);
                _lastRouteSummary = $"{dcTag} → Direct TCP ({fallbackIp})";
                EmitStatus();

                await BridgeTcpAsync(clientStream, remoteStream, crypto, ct).ConfigureAwait(false);
                return true;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                int fails = _tcpFailures.AddOrUpdate(tcpKey, 1, (_, prev) => prev + 1);
                double delaySec = Math.Min(30.0 * Math.Pow(2, Math.Min(fails - 1, 7)), 3600.0);
                _tcpRetryAfter[tcpKey] = DateTimeOffset.UtcNow.AddSeconds(delaySec);
                _log(LogLevel.Warning, "TG-Proxy", $"[{label}] TCP fallback к {fallbackIp}:443 не удался: {ex.GetBaseException().Message}");
            }
            finally
            {
                try { remote?.Close(); } catch { }
            }
        }

        return false;
    }

    private async Task<RawWebSocketClient?> ConnectCfWorkerAsync(int dc, string fallbackDst, CancellationToken ct)
    {
        var path = $"/apiws?dst={Uri.EscapeDataString(fallbackDst)}&dc={dc}";
        bool[] tlsModes = _activeSettings.DisableCfTls ? [false] : [true, false];

        foreach (var domain in _cfWorkerDomains)
        {
            foreach (bool secure in tlsModes)
            {
                try
                {
                    return await RawWebSocketClient.ConnectAsync(
                        domain,
                        domain,
                        path,
                        sni: null,
                        secure: secure,
                        bufferSize: SocketBufferSize,
                        timeout: TimeSpan.FromSeconds(7),
                        ct: ct).ConfigureAwait(false);
                }
                catch
                {
                    if (ct.IsCancellationRequested)
                        return null;
                }
            }
        }

        return null;
    }

    private async Task<(RawWebSocketClient Socket, string BaseDomain, bool UsedTls)?> ConnectCfProxyAsync(int dc, CancellationToken ct)
    {
        int effectiveDc = dc == 203 ? 2 : dc;
        bool allowTls = !_activeSettings.DisableCfTls;
        bool tlsFirst = allowTls && !IsCfTlsInGlobalCooldown;
        int timeouts = 0;

        var candidates = _cfBalancer.GetCandidateDomains(dc);
        if (allowTls && candidates.Count == 1)
            candidates.Add(candidates[0]);

        var now = DateTimeOffset.UtcNow;
        for (int idx = 0; idx < candidates.Count; idx++)
        {
            if (ct.IsCancellationRequested)
                return null;

            var baseDomain = candidates[idx];
            // Не тратим время на HTTP:80, если TLS:443 работает — переключаемся на HTTP:80 только после таймаута TLS!
            bool useTls = allowTls && (timeouts == 0 ? tlsFirst : (tlsFirst != ((timeouts % 2) == 1)));
            if (allowTls && candidates.Count == 2 && idx == 1 && timeouts == 0)
                useTls = !tlsFirst;

            var key = (baseDomain, useTls);
            if (_cfCooldownUntil.TryGetValue(key, out var until) && now < until)
                continue;

            var host = $"kws{effectiveDc}.{baseDomain}";
            var attemptTimeout = TimeSpan.FromSeconds(CfConnectTimeoutsSec[Math.Min(timeouts, CfConnectTimeoutsSec.Length - 1)]);

            try
            {
                var ws = await RawWebSocketClient.ConnectAsync(
                    host,
                    host,
                    MtProtoProtocol.WsPath,
                    sni: null,
                    secure: useTls,
                    bufferSize: SocketBufferSize,
                    timeout: attemptTimeout,
                    ct: ct).ConfigureAwait(false);

                _cfCooldownUntil.TryRemove(key, out _);
                if (useTls)
                    Interlocked.Increment(ref _cfTlsWins);
                else
                    Interlocked.Increment(ref _cfPlainWins);

                return (ws, baseDomain, useTls);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                _cfCooldownUntil[key] = DateTimeOffset.UtcNow + CfTimeoutCooldown;
                timeouts++;
                if (timeouts >= CfConnectTimeoutsSec.Length)
                    break;
            }
            catch (Exception ex)
            {
                bool dnsDead = ex.GetBaseException() is SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData };
                var cd = dnsDead ? TimeSpan.FromMinutes(10) : CfTimeoutCooldown;
                _cfCooldownUntil[key] = DateTimeOffset.UtcNow + cd;
                if (dnsDead)
                    _cfCooldownUntil[(baseDomain, !useTls)] = DateTimeOffset.UtcNow + cd;
            }
        }

        return null;
    }

    private async Task BridgeWsAsync(
        NetworkStream clientStream,
        RawWebSocketClient ws,
        MtProtoCryptoContext crypto,
        MtProtoMsgSplitter? splitter,
        CancellationToken ct,
        bool watchMediaTlsStall = false)
    {
        using var bridgeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var token = bridgeCts.Token;

        long lastClientSendTicks = 0;
        long lastUpstreamRecvTicks = Stopwatch.GetTimestamp();

        var upTask = Task.Run(async () =>
        {
            var rawBuf = new byte[65536];
            var plainBuf = new byte[65536];
            var encBuf = new byte[65536];

            while (!token.IsCancellationRequested)
            {
                int read = await clientStream.ReadAsync(rawBuf, token).ConfigureAwait(false);
                if (read == 0)
                {
                    var tail = splitter?.Flush();
                    if (tail is { Length: > 0 })
                        await ws.SendBinaryAsync(tail, token).ConfigureAwait(false);
                    break;
                }

                Interlocked.Add(ref _bytesUp, read);
                var rawSpan = rawBuf.AsSpan(0, read);
                var plainSpan = plainBuf.AsSpan(0, read);
                var encSpan = encBuf.AsSpan(0, read);

                crypto.ClientDecryptor.Transform(rawSpan, plainSpan);
                crypto.TelegramEncryptor.Transform(plainSpan, encSpan);

                if (splitter is not null)
                {
                    var parts = splitter.Split(encSpan, plainSpan);
                    if (parts.Count == 1)
                        await ws.SendBinaryAsync(parts[0], token).ConfigureAwait(false);
                    else if (parts.Count > 1)
                        await ws.SendBinaryBatchAsync(parts, token).ConfigureAwait(false);
                }
                else
                {
                    await ws.SendBinaryAsync(encBuf.AsMemory(0, read), token).ConfigureAwait(false);
                }

                Volatile.Write(ref lastClientSendTicks, Stopwatch.GetTimestamp());
            }
        }, CancellationToken.None);

        var downTask = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                var data = await ws.ReceiveBinaryAsync(token).ConfigureAwait(false);
                if (data is null)
                    break;

                Volatile.Write(ref lastUpstreamRecvTicks, Stopwatch.GetTimestamp());
                Interlocked.Add(ref _bytesDown, data.Length);
                crypto.TelegramDecryptor.Transform(data, data);
                crypto.ClientEncryptor.Transform(data, data);
                await clientStream.WriteAsync(data, token).ConfigureAwait(false);
                await clientStream.FlushAsync(token).ConfigureAwait(false);
            }
        }, CancellationToken.None);

        Task? stallWatchTask = watchMediaTlsStall
            ? Task.Run(async () =>
            {
                while (!token.IsCancellationRequested)
                {
                    await Task.Delay(TimeSpan.FromSeconds(3), token).ConfigureAwait(false);
                    long sentTicks = Volatile.Read(ref lastClientSendTicks);
                    long recvTicks = Volatile.Read(ref lastUpstreamRecvTicks);
                    if (sentTicks > recvTicks)
                    {
                        double waitingSec = (Stopwatch.GetTimestamp() - sentTicks) / (double)Stopwatch.Frequency;
                        if (waitingSec >= 18.0)
                        {
                            _log(LogLevel.Warning, "TG-Proxy",
                                "CF Proxy TLS медиа-поток завис без ответа 18с (возможен 16КБ дроп ТСПУ) — переключаемся на быстрый CF Proxy HTTP:80.");
                            OnCfTlsGloballyBlocked();
                            break;
                        }
                    }
                }
            }, CancellationToken.None)
            : null;

        try
        {
            if (stallWatchTask is not null)
                await Task.WhenAny(upTask, downTask, stallWatchTask).ConfigureAwait(false);
            else
                await Task.WhenAny(upTask, downTask).ConfigureAwait(false);
        }
        finally
        {
            try { bridgeCts.Cancel(); } catch { }
            try
            {
                if (stallWatchTask is not null)
                    await Task.WhenAll(upTask, downTask, stallWatchTask).ConfigureAwait(false);
                else
                    await Task.WhenAll(upTask, downTask).ConfigureAwait(false);
            }
            catch { }
        }
    }

    private async Task BridgeTcpAsync(
        NetworkStream clientStream,
        NetworkStream remoteStream,
        MtProtoCryptoContext crypto,
        CancellationToken ct)
    {
        using var bridgeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var token = bridgeCts.Token;

        var upTask = Task.Run(async () =>
        {
            var buf = new byte[65536];
            var plain = new byte[65536];
            var enc = new byte[65536];
            while (!token.IsCancellationRequested)
            {
                int read = await clientStream.ReadAsync(buf, token).ConfigureAwait(false);
                if (read == 0)
                    break;

                Interlocked.Add(ref _bytesUp, read);
                crypto.ClientDecryptor.Transform(buf.AsSpan(0, read), plain.AsSpan(0, read));
                crypto.TelegramEncryptor.Transform(plain.AsSpan(0, read), enc.AsSpan(0, read));
                await remoteStream.WriteAsync(enc.AsMemory(0, read), token).ConfigureAwait(false);
                await remoteStream.FlushAsync(token).ConfigureAwait(false);
            }
        }, CancellationToken.None);

        var downTask = Task.Run(async () =>
        {
            var buf = new byte[65536];
            var plain = new byte[65536];
            var enc = new byte[65536];
            while (!token.IsCancellationRequested)
            {
                int read = await remoteStream.ReadAsync(buf, token).ConfigureAwait(false);
                if (read == 0)
                    break;

                Interlocked.Add(ref _bytesDown, read);
                crypto.TelegramDecryptor.Transform(buf.AsSpan(0, read), plain.AsSpan(0, read));
                crypto.ClientEncryptor.Transform(plain.AsSpan(0, read), enc.AsSpan(0, read));
                await clientStream.WriteAsync(enc.AsMemory(0, read), token).ConfigureAwait(false);
                await clientStream.FlushAsync(token).ConfigureAwait(false);
            }
        }, CancellationToken.None);

        try
        {
            await Task.WhenAny(upTask, downTask).ConfigureAwait(false);
        }
        finally
        {
            try { bridgeCts.Cancel(); } catch { }
            try { await Task.WhenAll(upTask, downTask).ConfigureAwait(false); } catch { }
        }
    }

    private async Task WarmupPoolsInternalAsync(CancellationToken ct)
    {
        if (_activeSettings.PoolSize > 0 && _dcRedirects.Count > 0)
        {
            foreach (var (dc, ip) in _dcRedirects)
            {
                if (ct.IsCancellationRequested)
                    return;

                foreach (bool isMedia in new[] { false, true })
                {
                    var key = (dc, isMedia, _activeSettings.ForceTestDc);
                    var domains = MtProtoProtocol.GetWsDomains(dc, isMedia);
                    var path = _activeSettings.ForceTestDc ? MtProtoProtocol.WsPathTest : MtProtoProtocol.WsPath;
                    SchedulePoolRefill(key, ip, domains, path, ct);
                }
            }
        }

        // Фоновый прогрев HTTP/2-линии для DC2/DC4 (одновременно за ~2.5с авто-определяет,
        // доступен ли Cloudflare TLS:443 у провайдера или нужно сразу идти через быстрый CF Proxy HTTP:80)
        var h2 = Volatile.Read(ref _h2Media);
        if (h2 is not null
            && _activeSettings.EnableCfH2Media
            && _activeSettings.EnableCfProxyFallback
            && !_activeSettings.DisableCfTls
            && !_activeSettings.ForceTestDc)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    var dom2 = await h2.AcquireReadyDomainAsync(2, _cfBalancer.GetCandidateDomains(2), ct).ConfigureAwait(false);
                    if (!string.IsNullOrEmpty(dom2))
                    {
                        _cfBalancer.PinDomainForDc(2, dom2);
                        var dom4 = await h2.AcquireReadyDomainAsync(4, _cfBalancer.GetCandidateDomains(4), ct).ConfigureAwait(false);
                        if (!string.IsNullOrEmpty(dom4))
                            _cfBalancer.PinDomainForDc(4, dom4);
                    }
                }
                catch { }
            }, CancellationToken.None);
        }

        await Task.CompletedTask;
    }

    private void SchedulePoolRefill(
        (int Dc, bool IsMedia, bool IsTest) key,
        string targetIp,
        IReadOnlyList<string> domains,
        string path,
        CancellationToken ct)
    {
        if (_activeSettings.PoolSize <= 0 || ct.IsCancellationRequested)
            return;
        if (_wsRetryAfter.TryGetValue(key, out var retryAt) && DateTimeOffset.UtcNow < retryAt)
            return;
        if (!_wsRefilling.TryAdd(key, 1))
            return;

        _ = Task.Run(async () =>
        {
            try
            {
                var queue = _wsPool.GetOrAdd(key, _ => new ConcurrentQueue<PooledWs>());
                int needed = _activeSettings.PoolSize - queue.Count;
                if (needed <= 0)
                    return;

                var connectTasks = Enumerable.Range(0, needed)
                    .Select(_ => ConnectDirectWsOneAsync(targetIp, domains, path, ct))
                    .ToArray();

                var results = await Task.WhenAll(connectTasks).ConfigureAwait(false);
                int connected = 0;
                var now = DateTimeOffset.UtcNow;
                foreach (var ws in results)
                {
                    if (ws is null)
                        continue;

                    if (ct.IsCancellationRequested)
                    {
                        _ = QuietCloseAsync(ws);
                        continue;
                    }

                    queue.Enqueue(new PooledWs(ws, now));
                    connected++;
                }

                if (connected > 0)
                {
                    _wsFailures.TryRemove(key, out _);
                    _wsRetryAfter.TryRemove(key, out _);
                }
                else if (!ct.IsCancellationRequested)
                {
                    int fails = _wsFailures.AddOrUpdate(key, 1, (_, prev) => prev + 1);
                    double delaySec = Math.Min(Math.Pow(2, Math.Min(fails - 1, 10)), 1800.0);
                    _wsRetryAfter[key] = DateTimeOffset.UtcNow.AddSeconds(delaySec);
                }
            }
            catch
            {
                // Не прерываем работу пула
            }
            finally
            {
                _wsRefilling.TryRemove(key, out _);
            }
        }, CancellationToken.None);
    }

    private async Task PoolMaintenanceLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
                var now = DateTimeOffset.UtcNow;

                foreach (var (key, queue) in _wsPool)
                {
                    int count = queue.Count;
                    for (int i = 0; i < count; i++)
                    {
                        if (!queue.TryDequeue(out var item))
                            break;

                        if (now - item.CreatedAt >= WsPoolMaxAge || item.Socket.IsClosed)
                            _ = QuietCloseAsync(item.Socket);
                        else
                            queue.Enqueue(item);
                    }

                    if (queue.Count < _activeSettings.PoolSize
                        && _dcRedirects.TryGetValue(key.Dc, out var ip))
                    {
                        var domains = MtProtoProtocol.GetWsDomains(key.Dc, key.IsMedia);
                        var path = key.IsTest ? MtProtoProtocol.WsPathTest : MtProtoProtocol.WsPath;
                        SchedulePoolRefill(key, ip, domains, path, ct);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Штатная остановка
        }
    }

    private async Task RefreshCfDomainsLoopAsync(CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Nebula-TG-Proxy/2.3");

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var url = $"{MtProtoProtocol.CfProxyDomainsUrl}?r={Random.Shared.Next(100000, 999999)}";
                var text = await http.GetStringAsync(url, ct).ConfigureAwait(false);
                var decoded = text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Where(l => !l.StartsWith('#'))
                    .Select(MtProtoProtocol.DecodeCfProxyDomain)
                    .Where(MtProtoProtocol.IsValidDomain)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                if (decoded.Count >= 3)
                {
                    _cfBalancer.UpdateDomains(decoded);
                    _log(LogLevel.Info, "TG-Proxy", $"Обновлён пул резервных CF-доменов ({decoded.Count} шт.).");
                }
            }
            catch
            {
                // Остаёмся на встроенном пуле доменов
            }

            try
            {
                await Task.Delay(TimeSpan.FromHours(1), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private void ClearWsPools()
    {
        foreach (var (_, queue) in _wsPool)
        {
            while (queue.TryDequeue(out var item))
                _ = QuietCloseAsync(item.Socket);
        }

        _wsPool.Clear();
        _wsRefilling.Clear();
    }

    private void ResetMetricsAndBackoffs()
    {
        _activeConnections = 0;
        _totalConnections = 0;
        _wsConnections = 0;
        _frontingConnections = 0;
        _cfProxyConnections = 0;
        _h2MediaConnections = 0;
        _tcpFallbackConnections = 0;
        _poolHits = 0;
        _poolMisses = 0;
        _badHandshakes = 0;
        _bytesUp = 0;
        _bytesDown = 0;
        _cfTlsWins = 0;
        _cfPlainWins = 0;
        Interlocked.Exchange(ref _cfTlsCooldownUntilUtcTicks, 0);
        _tryFrontingFirst = true;

        _h2Media?.ResetState();
        _cfCooldownUntil.Clear();
        _tcpRetryAfter.Clear();
        _tcpFailures.Clear();
        _wsRetryAfter.Clear();
        _wsFailures.Clear();
    }

    private static async Task QuietCloseAsync(RawWebSocketClient ws)
    {
        try { await ws.CloseAsync().ConfigureAwait(false); } catch { }
    }

    private static async Task<bool> TryReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (read == 0)
                return false;
            offset += read;
        }

        return true;
    }

    private TgProxyStatusSnapshot BuildSnapshot()
    {
        var link = MtProtoProtocol.BuildTelegramProxyLink(_boundHost, _boundPort, _activeSettings.Secret);
        return new TgProxyStatusSnapshot(
            _state,
            _boundHost,
            _boundPort,
            link,
            _startedAt,
            Volatile.Read(ref _activeConnections),
            Interlocked.Read(ref _totalConnections),
            Interlocked.Read(ref _wsConnections),
            Interlocked.Read(ref _frontingConnections),
            Interlocked.Read(ref _cfProxyConnections),
            Interlocked.Read(ref _h2MediaConnections),
            Volatile.Read(ref _h2Media)?.TotalH2Requests ?? 0,
            Interlocked.Read(ref _tcpFallbackConnections),
            Interlocked.Read(ref _poolHits),
            Interlocked.Read(ref _poolMisses),
            Interlocked.Read(ref _badHandshakes),
            Interlocked.Read(ref _bytesUp),
            Interlocked.Read(ref _bytesDown),
            _lastRouteSummary,
            _lastError);
    }

    private void EmitStatus() => StatusChanged?.Invoke(BuildSnapshot());

    public static string FormatBytes(long bytes)
    {
        double val = bytes;
        string[] units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
        int u = 0;
        while (val >= 1024 && u < units.Length - 1)
        {
            val /= 1024.0;
            u++;
        }

        return u == 0 ? $"{bytes} Б" : $"{val:0.0} {units[u]}";
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        try { _runCts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        ClearWsPools();
        var oldH2 = Interlocked.Exchange(ref _h2Media, null);
        try { oldH2?.Dispose(); } catch { }
        try { _runCts?.Dispose(); } catch { }
        _lifecycleLock.Dispose();
    }

    private sealed record PooledWs(RawWebSocketClient Socket, DateTimeOffset CreatedAt);

    private sealed class CfDomainBalancer
    {
        private readonly object _lock = new();
        private List<string> _domains = [];
        private readonly Dictionary<int, string> _pinnedPerDc = new();

        public void UpdateDomains(IEnumerable<string> domains)
        {
            lock (_lock)
            {
                _domains = domains.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (_domains.Count == 0)
                    return;

                foreach (int dc in new[] { 1, 2, 3, 4, 5, 203 })
                {
                    if (!_pinnedPerDc.TryGetValue(dc, out var current) || !_domains.Contains(current))
                        _pinnedPerDc[dc] = _domains[Random.Shared.Next(_domains.Count)];
                }
            }
        }

        public void PinDomainForDc(int dc, string domain)
        {
            lock (_lock)
            {
                _pinnedPerDc[dc] = domain;
            }
        }

        public List<string> GetCandidateDomains(int dc)
        {
            lock (_lock)
            {
                var result = new List<string>(_domains.Count);
                if (_pinnedPerDc.TryGetValue(dc, out var pinned))
                    result.Add(pinned);

                var rest = _domains.Where(d => !string.Equals(d, pinned, StringComparison.OrdinalIgnoreCase)).ToList();
                for (int i = rest.Count - 1; i > 0; i--)
                {
                    int j = Random.Shared.Next(i + 1);
                    (rest[i], rest[j]) = (rest[j], rest[i]);
                }

                result.AddRange(rest);
                return result;
            }
        }
    }
}
