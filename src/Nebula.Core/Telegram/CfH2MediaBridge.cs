using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Threading.Channels;
using Nebula.Core.Engine;

namespace Nebula.Core.Telegram;

/// <summary>
/// Нативный HTTP/2 ускоритель медиа-трафика Telegram на .NET 9 (POST https://kws{dc}.{cf-domain}/api).
/// Реализует полноценный движок пулинга HTTP/2-линий, Replay/Poll-восстановления и ротации слотов:
/// — обходит троттлинг 149.154.167.220 и блокировки DC1/DC3/DC5 в РФ;
/// — автоматически дотягивает отложенные сервером Telegram ответы (upload.file после new_session_created/msgs_ack)
///   через безопасный replay последнего зашифрованного MTProto-пакета, полностью устраняя зависания медиа на 0%;
/// — освобождает зависшие слоты загрузки (capacity rotation) и держит 65-секундный таймаут long-poll,
///   а при сбое H2-маршрута мгновенно переключается на здоровый CF-домен или WebSocket fallback.
/// </summary>
public sealed class CfH2MediaBridge : IDisposable
{
    public const int MaxNativePacketSize = 4 * 1024 * 1024;

    private const int MaxPlainPadding = 256;
    private const int MaxChannelRequests = 8;
    private const int MaxChannelBytes = 8 * 1024 * 1024;
    private const int MaxLaneRequests = 64;
    private const int MaxLaneBytes = 32 * 1024 * 1024;
    private const int MaxLaneReplyBytes = 32 * 1024 * 1024;
    private const int MaxReplyQueueItems = 16;

    private const int ReplayHistoryPackets = 16;
    private const int ReplayHistoryBytes = 64 * 1024;
    private const int MaxChannelReplays = 2;
    private const int ReplayMaxAttempts = 3;

    private static readonly TimeSpan DomainCooldown = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan DnsDeadDomainCooldown = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan DcFallbackCooldown = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan GlobalTlsBlockedCooldown = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan PreflightCacheTtl = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan PreflightTimeout = TimeSpan.FromSeconds(2.5);
    private static readonly TimeSpan SetupBudget = TimeSpan.FromSeconds(3.5);
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(65);
    private static readonly TimeSpan BodyReadStallTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan ReplayIdleDelay = TimeSpan.FromSeconds(1.0);
    private static readonly TimeSpan ReplayRequestDelay = TimeSpan.FromSeconds(3.0);
    private static readonly TimeSpan ReplayCheckInterval = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan ReplayMaxAge = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ReplaySlotRotationDelay = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ReplayRetryDelay = TimeSpan.FromSeconds(2.0);

    private readonly Action<LogLevel, string, string> _log;
    private readonly Action? _onGlobalTlsBlocked;
    private readonly ConcurrentDictionary<string, HttpLane> _lanes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _laneInitLocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<(int Dc, string Domain), DateTimeOffset> _preflightOkUntil = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _domainCooldownUntil = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, int> _dcZeroByteFailures = new();
    private readonly ConcurrentDictionary<int, DateTimeOffset> _dcH2CooldownUntil = new();

    private long _globalTlsBlockedUntilUtcTicks;
    private long _h2Requests;
    private long _h2Replays;
    private volatile bool _disposed;

    public long TotalH2Requests => Interlocked.Read(ref _h2Requests);
    public long TotalH2Replays => Interlocked.Read(ref _h2Replays);
    public bool IsGlobalTlsBlocked => DateTimeOffset.UtcNow.UtcTicks < Interlocked.Read(ref _globalTlsBlockedUntilUtcTicks);

    public CfH2MediaBridge(Action<LogLevel, string, string>? log = null, Action? onGlobalTlsBlocked = null)
    {
        _log = log ?? ((_, _, _) => { });
        _onGlobalTlsBlocked = onGlobalTlsBlocked;
    }

    public void ResetState()
    {
        _preflightOkUntil.Clear();
        _domainCooldownUntil.Clear();
        _dcZeroByteFailures.Clear();
        _dcH2CooldownUntil.Clear();
        Interlocked.Exchange(ref _globalTlsBlockedUntilUtcTicks, 0);
        Interlocked.Exchange(ref _h2Requests, 0);
        Interlocked.Exchange(ref _h2Replays, 0);
    }

    /// <summary>
    /// Выбирает первый живой CF-домен с подтверждённым HTTP/2 для указанного DC.
    /// Проверяет до 2 доменов параллельно с быстрым таймаутом 2.5с: если провайдер режет Cloudflare TLS:443,
    /// ставит глобальный cooldown на 90с и мгновенно переключает медиа на быстрый CF Proxy HTTP:80 без подвисаний!
    /// </summary>
    public async Task<string?> AcquireReadyDomainAsync(
        int dc,
        IReadOnlyList<string> candidateDomains,
        CancellationToken ct)
    {
        if (_disposed || candidateDomains.Count == 0 || IsGlobalTlsBlocked)
            return null;

        int effectiveDc = dc == 203 ? 2 : dc;
        if (!MtProtoProtocol.DcDefaultIps.ContainsKey(effectiveDc))
            return null;

        var now = DateTimeOffset.UtcNow;
        if (_dcH2CooldownUntil.TryGetValue(effectiveDc, out var dcCooldown) && now < dcCooldown)
            return null;

        // 1. Мгновенный возврат, если уже есть прогретый и валидный H2-домен для этого DC
        var toProbe = new List<string>(3);
        foreach (var domain in candidateDomains)
        {
            if (_domainCooldownUntil.TryGetValue(domain, out var coolUntil) && now < coolUntil)
                continue;

            var host = $"kws{effectiveDc}.{domain}";
            var cacheKey = (effectiveDc, domain);
            if (_preflightOkUntil.TryGetValue(cacheKey, out var okUntil)
                && now < okUntil
                && _lanes.TryGetValue(host, out var existingLane)
                && !existingLane.IsInCooldown)
            {
                return domain;
            }

            if (toProbe.Count < 3)
                toProbe.Add(domain);
        }

        if (toProbe.Count == 0)
            return null;

        // 2. Быстрый параллельный preflight до 3 доменов (отличаем DNS NXDOMAIN от реальной блокировки TLS:443!)
        using var setupCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        setupCts.CancelAfter(SetupBudget);

        int tlsOrNetFails = 0;
        var probeTasks = toProbe.Select(dom => ProbeSingleDomainAsync(effectiveDc, dom, setupCts.Token)).ToList();
        while (probeTasks.Count > 0)
        {
            var finished = await Task.WhenAny(probeTasks).ConfigureAwait(false);
            probeTasks.Remove(finished);
            var (status, domain) = await finished.ConfigureAwait(false);
            if (status == PreflightStatus.Ok)
            {
                try { setupCts.Cancel(); } catch { }
                return domain;
            }

            if (status == PreflightStatus.TlsOrNetworkFailed)
                tlsOrNetFails++;
        }

        // Если >= 2 живых по DNS CF-домена не ответили по TLS:443 — провайдер режет Cloudflare TLS.
        // Ставим глобальный cooldown на 120с, чтобы все DC1–DC5 сразу шли через быстрый CF Proxy HTTP:80!
        if (!ct.IsCancellationRequested && tlsOrNetFails >= 2)
        {
            TriggerGlobalTlsBlocked("Cloudflare TLS:443 недоступен у провайдера — автоматически переводим медиа-канал на быстрый CF Proxy HTTP:80 (MTProto-шифрование сохранено).");
        }

        return null;
    }

    private enum PreflightStatus { Ok, DnsNotFound, TlsOrNetworkFailed }

    private void TriggerGlobalTlsBlocked(string logMessage)
    {
        long nowTicks = DateTimeOffset.UtcNow.UtcTicks;
        long nextUntil = (DateTimeOffset.UtcNow + GlobalTlsBlockedCooldown).UtcTicks;
        long prev = Interlocked.Exchange(ref _globalTlsBlockedUntilUtcTicks, nextUntil);
        if (prev < nowTicks)
            _log(LogLevel.Info, "TG-H2", logMessage);
        _onGlobalTlsBlocked?.Invoke();
    }

    private async Task<(PreflightStatus Status, string Domain)> ProbeSingleDomainAsync(int effectiveDc, string domain, CancellationToken ct)
    {
        var host = $"kws{effectiveDc}.{domain}";
        var cacheKey = (effectiveDc, domain);
        var initLock = _laneInitLocks.GetOrAdd(host, _ => new SemaphoreSlim(1, 1));
        try
        {
            await initLock.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return (PreflightStatus.TlsOrNetworkFailed, domain);
        }

        try
        {
            if (_disposed || ct.IsCancellationRequested)
                return (PreflightStatus.TlsOrNetworkFailed, domain);

            if (_preflightOkUntil.TryGetValue(cacheKey, out var okUntil)
                && DateTimeOffset.UtcNow < okUntil
                && _lanes.TryGetValue(host, out var cachedLane)
                && !cachedLane.IsInCooldown)
            {
                return (PreflightStatus.Ok, domain);
            }

            var lane = GetOrCreateLane(host);
            if (lane.IsInCooldown)
                return (PreflightStatus.TlsOrNetworkFailed, domain);

            var status = await PreflightHttp2Async(lane, ct).ConfigureAwait(false);
            if (status == PreflightStatus.Ok)
            {
                _preflightOkUntil[cacheKey] = DateTimeOffset.UtcNow + PreflightCacheTtl;
                _domainCooldownUntil.TryRemove(domain, out _);
                return (PreflightStatus.Ok, domain);
            }

            var cooldown = status == PreflightStatus.DnsNotFound ? DnsDeadDomainCooldown : DomainCooldown;
            lane.MarkCooldown(cooldown);
            _domainCooldownUntil[domain] = DateTimeOffset.UtcNow + cooldown;
            return (status, domain);
        }
        finally
        {
            initLock.Release();
        }
    }

    /// <summary>
    /// Двусторонний мост: читает MTProto-пакеты от Telegram Desktop/AyuGram, мультиплексирует их
    /// по HTTP/2 POST https://kws{dc}.{domain}/api с автоматическим Replay/Poll-восстановлением
    /// и возвращает ответы обратно клиенту.
    /// </summary>
    public async Task BridgeChannelAsync(
        NetworkStream clientStream,
        MtProtoCryptoContext crypto,
        uint protoInt,
        int dc,
        string initialDomain,
        Func<IReadOnlyList<string>> getCandidateDomains,
        Action<long> addBytesUp,
        Action<long> addBytesDown,
        CancellationToken ct)
    {
        if (_disposed)
            return;

        _ = getCandidateDomains; // Поддерживаем совместимость сигнатуры; переключение домена происходит через cooldown линии при переподключении
        int effectiveDc = dc == 203 ? 2 : dc;
        var host = $"kws{effectiveDc}.{initialDomain}";
        var lane = GetOrCreateLane(host);

        using var channel = new H2MediaChannel(
            this,
            lane,
            effectiveDc,
            initialDomain,
            protoInt,
            addBytesUp,
            addBytesDown,
            _log);

        await channel.RunAsync(clientStream, crypto, ct).ConfigureAwait(false);

        if (channel.StalledOnBody && !ct.IsCancellationRequested)
        {
            // Детектор 16КБ ТСПУ-дропа Cloudflare TLS: даже если мелкие пакеты (<16КБ) прошли,
            // залипание чтения тела ответа на 10с означает дроп CF TLS — мгновенно переводим все медиа на CF Proxy HTTP:80!
            TriggerGlobalTlsBlocked($"DC{effectiveDc}m: обнаружено залипание скачивания по CF TLS:443 (16КБ ТСПУ-дроп) — переводим медиа на быстрый CF Proxy HTTP:80.");
        }
        else if (channel.BytesDown > 0)
        {
            _dcZeroByteFailures.TryRemove(effectiveDc, out _);
            _dcH2CooldownUntil.TryRemove(effectiveDc, out _);
        }
        else if (channel.FailedWithH2Error && !ct.IsCancellationRequested)
        {
            int fails = _dcZeroByteFailures.AddOrUpdate(effectiveDc, 1, (_, prev) => prev + 1);
            if (fails >= 2)
            {
                _dcH2CooldownUntil[effectiveDc] = DateTimeOffset.UtcNow + DcFallbackCooldown;
                _dcZeroByteFailures.TryRemove(effectiveDc, out _);
                _log(LogLevel.Warning, "TG-H2",
                    $"DC{effectiveDc}m: H2 дважды завершился без данных — временно переключаем медиа на WebSocket ({DcFallbackCooldown.TotalSeconds:0}с).");
            }
        }
    }

    private HttpLane GetOrCreateLane(string host)
    {
        return _lanes.GetOrAdd(host, h => new HttpLane(h, _log));
    }

    private static async Task<PreflightStatus> PreflightHttp2Async(HttpLane lane, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(PreflightTimeout);

            using var req = new HttpRequestMessage(HttpMethod.Head, lane.EndpointUrl)
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact
            };
            using var resp = await lane.Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            int code = (int)resp.StatusCode;
            // Telegram nginx /api отвечает 501 (или 2xx/405) на HEAD — подтверждает живой HTTP/2 туннель до Telegram!
            return resp.Version.Major >= 2 && ((code >= 200 && code < 300) || code is 405 or 501)
                ? PreflightStatus.Ok
                : PreflightStatus.TlsOrNetworkFailed;
        }
        catch (Exception ex)
        {
            if (ex.GetBaseException() is SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData })
                return PreflightStatus.DnsNotFound;
            return PreflightStatus.TlsOrNetworkFailed;
        }
    }

    private void MarkHostCooldown(string domain, HttpLane lane)
    {
        lane.MarkCooldown(DomainCooldown);
        _domainCooldownUntil[domain] = DateTimeOffset.UtcNow + DomainCooldown;
    }

    /// <summary>
    /// Читает один нативный MTProto-пакет из потока клиента (Abridged / Intermediate / PaddedIntermediate),
    /// снимает случайный padding (для dd-secret PaddedIntermediate) и возвращает чистый MTProto body.
    /// </summary>
    public static async Task<(byte[] Body, bool QuickAck, int WireBytes)?> TryReadNativePacketAsync(
        Stream stream,
        AesCtrStream decryptor,
        uint protoInt,
        CancellationToken ct)
    {
        int headerBytes;
        int length;
        bool quickAck;

        if (protoInt == MtProtoProtocol.ProtoAbridged)
        {
            var one = new byte[1];
            if (!await TryReadExactAsync(stream, one, ct).ConfigureAwait(false))
                return null;
            decryptor.Transform(one, one);

            quickAck = (one[0] & 0x80) != 0;
            int words = one[0] & 0x7F;
            if (words == 0x7F)
            {
                var ext = new byte[3];
                if (!await TryReadExactAsync(stream, ext, ct).ConfigureAwait(false))
                    return null;
                decryptor.Transform(ext, ext);
                words = ext[0] | (ext[1] << 8) | (ext[2] << 16);
                headerBytes = 4;
            }
            else
            {
                headerBytes = 1;
            }

            length = words * 4;
        }
        else
        {
            var hdr = new byte[4];
            if (!await TryReadExactAsync(stream, hdr, ct).ConfigureAwait(false))
                return null;
            decryptor.Transform(hdr, hdr);

            uint raw = BinaryPrimitives.ReadUInt32LittleEndian(hdr);
            quickAck = (raw & 0x80000000u) != 0;
            length = (int)(raw & 0x7FFFFFFFu);
            headerBytes = 4;
        }

        int maxAllowed = MaxNativePacketSize + (protoInt == MtProtoProtocol.ProtoPaddedIntermediate ? MaxPlainPadding : 0);
        if (length < 24 || length > maxAllowed)
            throw new InvalidDataException($"MTProto native packet length out of bounds: {length}");

        var body = new byte[length];
        if (!await TryReadExactAsync(stream, body, ct).ConfigureAwait(false))
            return null;
        decryptor.Transform(body, body);

        if (protoInt == MtProtoProtocol.ProtoPaddedIntermediate)
            body = StripPaddedIntermediatePadding(body);

        if (body.Length == 0 || (body.Length % 4) != 0 || body.Length > MaxNativePacketSize)
            throw new InvalidDataException($"Invalid MTProto packet alignment/size: {body.Length}");

        return (body, quickAck, headerBytes + length);
    }

    public static byte[] StripPaddedIntermediatePadding(byte[] body)
    {
        bool isUnencrypted = body.Length >= 20
            && BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(0, 8)) == 0;

        int packetLen;
        int maxPad;
        if (isUnencrypted)
        {
            int msgDataLen = BinaryPrimitives.ReadInt32LittleEndian(body.AsSpan(16, 4));
            packetLen = 20 + msgDataLen;
            maxPad = MaxPlainPadding;
        }
        else
        {
            packetLen = 24 + ((body.Length - 24) / 16) * 16;
            maxPad = 15;
        }

        int pad = body.Length - packetLen;
        if (packetLen < 24 || packetLen > body.Length || pad < 0 || pad > maxPad)
            throw new InvalidDataException($"Invalid PaddedIntermediate padding: frame={body.Length}, packet={packetLen}, pad={pad}");

        return packetLen == body.Length ? body : body[..packetLen];
    }

    public static byte[] EncodeNativeReply(ReadOnlySpan<byte> body, uint protoInt)
    {
        if (body.Length == 0 || (body.Length % 4) != 0 || body.Length > MaxNativePacketSize)
            throw new InvalidDataException($"Invalid HTTP MTProto response length: {body.Length}");

        if (protoInt == MtProtoProtocol.ProtoAbridged)
        {
            int words = body.Length / 4;
            if (words < 0x7F)
            {
                var outBuf = new byte[1 + body.Length];
                outBuf[0] = (byte)words;
                body.CopyTo(outBuf.AsSpan(1));
                return outBuf;
            }
            else
            {
                var outBuf = new byte[4 + body.Length];
                outBuf[0] = 0x7F;
                outBuf[1] = (byte)(words & 0xFF);
                outBuf[2] = (byte)((words >> 8) & 0xFF);
                outBuf[3] = (byte)((words >> 16) & 0xFF);
                body.CopyTo(outBuf.AsSpan(4));
                return outBuf;
            }
        }
        else
        {
            int padLen = protoInt == MtProtoProtocol.ProtoPaddedIntermediate ? Random.Shared.Next(0, 4) : 0;
            var outBuf = new byte[4 + body.Length + padLen];
            BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(0, 4), (uint)(body.Length + padLen));
            body.CopyTo(outBuf.AsSpan(4));
            if (padLen > 0)
                RandomNumberGenerator.Fill(outBuf.AsSpan(4 + body.Length, padLen));
            return outBuf;
        }
    }

    public static byte[] EncodeNativeTransportError(int negativeCode, uint protoInt)
    {
        Span<byte> errBody = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(errBody, negativeCode);
        return EncodeNativeReply(errBody, protoInt);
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

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;

        foreach (var (_, lane) in _lanes)
            lane.Dispose();
        _lanes.Clear();

        foreach (var (_, sem) in _laneInitLocks)
        {
            try { sem.Dispose(); } catch { }
        }
        _laneInitLocks.Clear();
    }

    private sealed class MtProtoTransportErrorException(int code, string source)
        : Exception($"{code} ({source})")
    {
        public int Code { get; } = code;
    }

    /// <summary>Постоянная HTTP/2-линия к одному хосту kws{dc}.{domain}/api, разделяемая между каналами.</summary>
    private sealed class HttpLane : IDisposable
    {
        private readonly SocketsHttpHandler _handler;
        private readonly object _capLock = new();
        private readonly List<TaskCompletionSource<bool>> _capWaiters = [];
        private int _inflight;
        private long _queuedBytes;
        private long _replyBufferBytes;
        private long _cooldownUntilUtcTicks;
        private volatile bool _disposed;

        public string Host { get; }
        public string EndpointUrl { get; }
        public HttpClient Http { get; }

        public bool IsInCooldown => DateTimeOffset.UtcNow.UtcTicks < Interlocked.Read(ref _cooldownUntilUtcTicks);

        public HttpLane(string host, Action<LogLevel, string, string> log)
        {
            _ = log;
            Host = host;
            EndpointUrl = $"https://{host}/api";

            _handler = new SocketsHttpHandler
            {
                EnableMultipleHttp2Connections = true,
                InitialHttp2StreamWindowSize = 2 * 1024 * 1024,
                PooledConnectionLifetime = TimeSpan.FromMinutes(10),
                PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
                KeepAlivePingPolicy = HttpKeepAlivePingPolicy.WithActiveRequests,
                KeepAlivePingDelay = TimeSpan.FromSeconds(20),
                KeepAlivePingTimeout = TimeSpan.FromSeconds(10),
                ConnectTimeout = TimeSpan.FromSeconds(6),
                AutomaticDecompression = DecompressionMethods.None,
                AllowAutoRedirect = false,
                UseProxy = false,
                SslOptions = new SslClientAuthenticationOptions
                {
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ApplicationProtocols = [SslApplicationProtocol.Http2]
                },
                ConnectCallback = ConnectIpv4PreferredAsync
            };

            Http = new HttpClient(_handler, disposeHandler: false)
            {
                Timeout = Timeout.InfiniteTimeSpan
            };
            Http.DefaultRequestHeaders.UserAgent.ParseAdd("Nebula-TG-H2/3.8");
        }

        private static async ValueTask<Stream> ConnectIpv4PreferredAsync(
            SocketsHttpConnectionContext context,
            CancellationToken ct)
        {
            var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct).ConfigureAwait(false);
            var ordered = addresses.Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                .Concat(addresses.Where(a => a.AddressFamily != AddressFamily.InterNetwork))
                .ToArray();

            if (ordered.Length == 0)
                throw new SocketException((int)SocketError.HostNotFound);

            Exception? lastEx = null;
            foreach (var addr in ordered)
            {
                var socket = new Socket(addr.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true
                };
                try
                {
                    try
                    {
                        socket.ReceiveBufferSize = 512 * 1024;
                        socket.SendBufferSize = 512 * 1024;
                    }
                    catch
                    {
                        // Игнорируем ограничения ОС
                    }

                    await socket.ConnectAsync(addr, context.DnsEndPoint.Port, ct).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch (Exception ex)
                {
                    lastEx = ex;
                    socket.Dispose();
                    if (ct.IsCancellationRequested)
                        throw;
                }
            }

            throw lastEx ?? new SocketException((int)SocketError.HostUnreachable);
        }

        public void MarkCooldown(TimeSpan duration)
        {
            Interlocked.Exchange(ref _cooldownUntilUtcTicks, (DateTimeOffset.UtcNow + duration).UtcTicks);
        }

        public bool HasCapacity(int length)
        {
            lock (_capLock)
                return !_disposed && _inflight < MaxLaneRequests && _queuedBytes + length <= MaxLaneBytes;
        }

        public async Task<bool> ReserveAsync(int length, bool wait, CancellationToken ct)
        {
            while (true)
            {
                TaskCompletionSource<bool>? waiter = null;
                lock (_capLock)
                {
                    if (_disposed)
                        return false;
                    if (_inflight < MaxLaneRequests && _queuedBytes + length <= MaxLaneBytes)
                    {
                        _inflight++;
                        _queuedBytes += length;
                        return true;
                    }

                    if (!wait)
                        return false;

                    waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _capWaiters.Add(waiter);
                }

                using var reg = ct.Register(() => waiter.TrySetCanceled(ct));
                await waiter.Task.ConfigureAwait(false);
            }
        }

        public void Release(int length)
        {
            List<TaskCompletionSource<bool>>? toWake = null;
            lock (_capLock)
            {
                _inflight = Math.Max(0, _inflight - 1);
                _queuedBytes = Math.Max(0, _queuedBytes - length);
                if (_capWaiters.Count > 0)
                {
                    toWake = [.. _capWaiters];
                    _capWaiters.Clear();
                }
            }

            if (toWake is not null)
            {
                foreach (var w in toWake)
                    w.TrySetResult(true);
            }
        }

        public bool TryReserveReplyBytes(int delta)
        {
            long next = Interlocked.Add(ref _replyBufferBytes, delta);
            if (next <= MaxLaneReplyBytes)
                return true;

            Interlocked.Add(ref _replyBufferBytes, -delta);
            return false;
        }

        public void ReleaseReplyBytes(int delta)
        {
            if (delta > 0)
                Interlocked.Add(ref _replyBufferBytes, -delta);
        }

        public void Dispose()
        {
            if (_disposed)
                return;
            _disposed = true;

            List<TaskCompletionSource<bool>> toWake;
            lock (_capLock)
            {
                toWake = [.. _capWaiters];
                _capWaiters.Clear();
            }
            foreach (var w in toWake)
                w.TrySetResult(false);

            try { Http.Dispose(); } catch { }
            try { _handler.Dispose(); } catch { }
        }
    }

    private sealed class ReplayPacket
    {
        public required long SentAtTicks { get; init; }
        public required byte[] Body { get; init; }
        public required int Sequence { get; init; }
        public int Attempts;
        public long LastAttemptTicks;
        public InflightRequest? PendingReplay;
        public readonly HashSet<InflightRequest> Originals = [];
        public bool Retired;
        public byte[]? LastReplyPrefix;

        public bool Replayed => LastAttemptTicks > 0 || Attempts > 0;
    }

    private sealed class InflightRequest
    {
        public required int ByteLength { get; init; }
        public required bool IsReplay { get; init; }
        public required ReplayPacket? Packet { get; init; }
        public required CancellationTokenSource Cts { get; init; }
        public required long StartedTicks { get; init; }
        public long SentTicks;
        public bool ReceivingBody;
        public bool CancelledByRotation;
        public Task? WorkerTask;
    }

    /// <summary>
    /// Один нативный медиа-канал Telegram Desktop ↔ HTTP/2 POST /api с Replay/Poll-движком и ротацией слотов.
    /// </summary>
    private sealed class H2MediaChannel : IDisposable
    {
        private readonly CfH2MediaBridge _owner;
        private readonly HttpLane _lane;
        private readonly int _effectiveDc;
        private readonly string _domain;
        private readonly uint _protoInt;
        private readonly Action<long> _addBytesUp;
        private readonly Action<long> _addBytesDown;
        private readonly Action<LogLevel, string, string> _log;

        private readonly object _stateLock = new();
        private readonly List<TaskCompletionSource<bool>> _capWaiters = [];
        private readonly HashSet<InflightRequest> _pending = [];
        private readonly HashSet<InflightRequest> _replayPending = [];
        private readonly List<ReplayPacket> _replayHistory = [];
        private byte[]? _replayAuthKeyId;

        private readonly SemaphoreSlim _sendGate = new(1, 1);
        private readonly Channel<byte[]> _replyQueue = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(MaxReplyQueueItems)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait
        });

        private readonly CancellationTokenSource _channelCts = new();
        private readonly SemaphoreSlim _recoverySignal = new(0, 1);

        private int _pendingBytes;
        private int _readyReplyBytes;
        private bool _deliveringNative;
        private int _requestSeq;
        private long _lastProgressTicks = Stopwatch.GetTimestamp();
        private bool _uploadWaitingCapacity;
        private int _uploadWaitBytes;
        private bool _closed;
        private int _transportErrorCode;
        private long _bytesDown;
        private volatile bool _failedWithH2Error;
        private volatile bool _stalledOnBody;

        public long BytesDown => Interlocked.Read(ref _bytesDown);
        public bool FailedWithH2Error => _failedWithH2Error;
        public bool StalledOnBody => _stalledOnBody;

        public H2MediaChannel(
            CfH2MediaBridge owner,
            HttpLane lane,
            int effectiveDc,
            string domain,
            uint protoInt,
            Action<long> addBytesUp,
            Action<long> addBytesDown,
            Action<LogLevel, string, string> log)
        {
            _owner = owner;
            _lane = lane;
            _effectiveDc = effectiveDc;
            _domain = domain;
            _protoInt = protoInt;
            _addBytesUp = addBytesUp;
            _addBytesDown = addBytesDown;
            _log = log;
        }

        public async Task RunAsync(NetworkStream clientStream, MtProtoCryptoContext crypto, CancellationToken outerCt)
        {
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt, _channelCts.Token);
            var token = linkedCts.Token;

            var uploadTask = UploadLoopAsync(clientStream, crypto, token);
            var downloadTask = DownloadLoopAsync(clientStream, crypto, token);
            var recoverTask = RecoverLoopAsync(token);

            try
            {
                await Task.WhenAny(uploadTask, downloadTask, recoverTask).ConfigureAwait(false);
            }
            finally
            {
                CloseChannel();
                try { await Task.WhenAny(Task.WhenAll(uploadTask, downloadTask, recoverTask), Task.Delay(1500)).ConfigureAwait(false); } catch { }

                // Если Telegram вернул MTProto transport error (-403/-404/-429/-444), доставляем его клиенту перед закрытием
                int errCode = Volatile.Read(ref _transportErrorCode);
                if (errCode != 0 && !outerCt.IsCancellationRequested)
                {
                    try
                    {
                        var encoded = EncodeNativeTransportError(errCode, _protoInt);
                        crypto.ClientEncryptor.Transform(encoded, encoded);
                        await clientStream.WriteAsync(encoded, outerCt).ConfigureAwait(false);
                        await clientStream.FlushAsync(outerCt).ConfigureAwait(false);
                        _addBytesDown(encoded.Length);
                    }
                    catch
                    {
                        // Сокет уже закрыт клиентом
                    }
                }

                await CancelAllInflightAsync().ConfigureAwait(false);
            }
        }

        private async Task UploadLoopAsync(NetworkStream clientStream, MtProtoCryptoContext crypto, CancellationToken ct)
        {
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    var pkt = await TryReadNativePacketAsync(clientStream, crypto.ClientDecryptor, _protoInt, ct).ConfigureAwait(false);
                    if (pkt is null)
                        break;

                    _addBytesUp(pkt.Value.WireBytes);
                    await SendPacketAsync(pkt.Value.Body, replay: false, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // Закрытие канала
            }
            catch (IOException)
            {
                // Клиент закрыл сокет
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _log(LogLevel.Warning, "TG-H2", $"DC{_effectiveDc}m H2 разрыв чтения: {ex.GetBaseException().Message}");
            }
        }

        private async Task DownloadLoopAsync(NetworkStream clientStream, MtProtoCryptoContext crypto, CancellationToken ct)
        {
            try
            {
                await foreach (var replyBody in _replyQueue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
                {
                    lock (_stateLock)
                    {
                        _readyReplyBytes = Math.Max(0, _readyReplyBytes - replyBody.Length);
                        _deliveringNative = true;
                    }

                    try
                    {
                        var encoded = EncodeNativeReply(replyBody, _protoInt);
                        crypto.ClientEncryptor.Transform(encoded, encoded);
                        await clientStream.WriteAsync(encoded, ct).ConfigureAwait(false);
                        await clientStream.FlushAsync(ct).ConfigureAwait(false);
                        Interlocked.Add(ref _bytesDown, encoded.Length);
                        _addBytesDown(encoded.Length);
                    }
                    finally
                    {
                        lock (_stateLock)
                        {
                            _deliveringNative = false;
                            _lastProgressTicks = Stopwatch.GetTimestamp();
                        }
                        SignalRecoveryIfIdle();
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Закрытие канала
            }
            catch (IOException)
            {
                // Клиент закрыл сокет
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _log(LogLevel.Warning, "TG-H2", $"DC{_effectiveDc}m H2 ошибка записи клиенту: {ex.GetBaseException().Message}");
            }
        }

        private async Task<bool> SendPacketAsync(byte[] body, bool replay, CancellationToken ct)
        {
            if (replay)
            {
                if (!await _sendGate.WaitAsync(0, ct).ConfigureAwait(false))
                    return false;
            }
            else
            {
                await _sendGate.WaitAsync(ct).ConfigureAwait(false);
            }

            try
            {
                return await SendPacketCoreAsync(body, replay, ct).ConfigureAwait(false);
            }
            finally
            {
                if (!replay)
                {
                    lock (_stateLock)
                    {
                        _uploadWaitingCapacity = false;
                        _uploadWaitBytes = 0;
                    }
                }
                _sendGate.Release();
            }
        }

        private async Task<bool> SendPacketCoreAsync(byte[] body, bool replay, CancellationToken ct)
        {
            // 1. Ожидание слота канала (макс. 8 параллельных запросов / 8 МБ)
            if (!await WaitChannelCapacityAsync(body.Length, wait: !replay, ct).ConfigureAwait(false))
                return false;

            // 2. Ожидание слота HTTP/2 линии (макс. 64 параллельных запросов / 32 МБ)
            if (!replay)
            {
                lock (_stateLock)
                {
                    _uploadWaitingCapacity = true;
                    _uploadWaitBytes = body.Length;
                }
            }

            using var reserveTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            reserveTimeout.CancelAfter(RequestTimeout);
            if (!await _lane.ReserveAsync(body.Length, wait: !replay, reserveTimeout.Token).ConfigureAwait(false))
                return false;

            InflightRequest? req;
            ReplayPacket? packet;
            long nowTicks = Stopwatch.GetTimestamp();

            lock (_stateLock)
            {
                if (_closed || ct.IsCancellationRequested)
                {
                    _lane.Release(body.Length);
                    return false;
                }

                packet = replay ? FindReplayPacketLocked(body) : RememberPacketLocked(body, nowTicks);
                if (replay && (packet is null || packet.PendingReplay is not null || !IsReplayDueLocked(packet, nowTicks)))
                {
                    _lane.Release(body.Length);
                    return false;
                }

                _pendingBytes += body.Length;
                var reqCts = CancellationTokenSource.CreateLinkedTokenSource(_channelCts.Token);
                req = new InflightRequest
                {
                    ByteLength = body.Length,
                    IsReplay = replay,
                    Packet = packet,
                    Cts = reqCts,
                    StartedTicks = nowTicks
                };
                _pending.Add(req);

                if (packet is not null)
                {
                    if (replay)
                    {
                        _replayPending.Add(req);
                        packet.Attempts++;
                        packet.LastAttemptTicks = nowTicks;
                        packet.PendingReplay = req;
                        Interlocked.Increment(ref _owner._h2Replays);
                    }
                    else
                    {
                        packet.Originals.Add(req);
                        TrimHistoryLocked(nowTicks);
                    }
                }
            }

            req.WorkerTask = Task.Run(() => ExecuteRequestAsync(req, body), CancellationToken.None);
            return true;
        }

        private async Task<bool> WaitChannelCapacityAsync(int length, bool wait, CancellationToken ct)
        {
            using var timeoutCts = wait ? CancellationTokenSource.CreateLinkedTokenSource(ct) : null;
            timeoutCts?.CancelAfter(RequestTimeout);
            var effectiveCt = timeoutCts?.Token ?? ct;

            while (true)
            {
                TaskCompletionSource<bool>? waiter;
                lock (_stateLock)
                {
                    if (_closed)
                        return false;
                    if (_pending.Count < MaxChannelRequests && _pendingBytes + length <= MaxChannelBytes)
                    {
                        _uploadWaitingCapacity = false;
                        return true;
                    }

                    if (!wait)
                        return false;

                    _uploadWaitingCapacity = true;
                    _uploadWaitBytes = length;
                    waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _capWaiters.Add(waiter);
                }

                // Немедленно будим цикл восстановления, чтобы при необходимости освободить зависший старый слот
                TrySignalRecovery();

                using var reg = effectiveCt.Register(() => waiter.TrySetCanceled(effectiveCt));
                await waiter.Task.ConfigureAwait(false);
            }
        }

        private async Task ExecuteRequestAsync(InflightRequest req, byte[] body)
        {
            int bufferedLaneBytes = 0;
            try
            {
                Interlocked.Increment(ref _owner._h2Requests);

                using var reqTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(req.Cts.Token);
                reqTimeoutCts.CancelAfter(RequestTimeout);
                var reqToken = reqTimeoutCts.Token;

                using var content = new TrackingByteArrayContent(body, () =>
                {
                    lock (_stateLock)
                        req.SentTicks = Stopwatch.GetTimestamp();
                });

                using var httpReq = new HttpRequestMessage(HttpMethod.Post, _lane.EndpointUrl)
                {
                    Version = HttpVersion.Version20,
                    VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                    Content = content
                };
                httpReq.Headers.AcceptEncoding.ParseAdd("identity");

                using var resp = await _lane.Http.SendAsync(httpReq, HttpCompletionOption.ResponseHeadersRead, reqToken).ConfigureAwait(false);
                int status = (int)resp.StatusCode;

                if (resp.Version.Major < 2)
                    throw new HttpRequestException($"CF /api downgraded to HTTP/{resp.Version}");

                if (status is 403 or 404 or 429 or 444)
                    throw new MtProtoTransportErrorException(-status, $"HTTP {status}");

                if (status != 200)
                {
                    _owner.MarkHostCooldown(_domain, _lane);
                    throw new HttpRequestException($"CF /api HTTP {status}");
                }

                var mediaType = resp.Content.Headers.ContentType?.MediaType ?? string.Empty;
                if (mediaType.Contains("text/html", StringComparison.OrdinalIgnoreCase))
                {
                    _owner.MarkHostCooldown(_domain, _lane);
                    throw new InvalidDataException("CF /api returned HTML instead of MTProto");
                }

                lock (_stateLock)
                {
                    req.ReceivingBody = true;
                    _lastProgressTicks = Stopwatch.GetTimestamp();
                }

                long? declaredLength = resp.Content.Headers.ContentLength;
                if (declaredLength is < 0 or > MaxNativePacketSize)
                    throw new InvalidDataException($"H2 Content-Length out of bounds: {declaredLength}");

                using var ms = new MemoryStream(declaredLength is > 0 ? (int)Math.Min(declaredLength.Value, 256 * 1024) : 4096);
                await using var respStream = await resp.Content.ReadAsStreamAsync(reqToken).ConfigureAwait(false);
                var buf = new byte[64 * 1024];

                while (true)
                {
                    int read;
                    using (var stallCts = CancellationTokenSource.CreateLinkedTokenSource(reqToken))
                    {
                        stallCts.CancelAfter(BodyReadStallTimeout);
                        try
                        {
                            read = await respStream.ReadAsync(buf, stallCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!reqToken.IsCancellationRequested)
                        {
                            _stalledOnBody = true;
                            throw new IOException($"H2 body read stalled for {BodyReadStallTimeout.TotalSeconds:0}s at {ms.Length}B (possible 16KB CF TLS cutoff)");
                        }
                    }

                    if (read == 0)
                        break;

                    if (ms.Length + read > MaxNativePacketSize)
                        throw new InvalidDataException("H2 response exceeds max native packet size");

                    if (!_lane.TryReserveReplyBytes(read))
                        throw new IOException("H2 lane reply buffer limit reached");

                    bufferedLaneBytes += read;
                    ms.Write(buf, 0, read);

                    lock (_stateLock)
                        _lastProgressTicks = Stopwatch.GetTimestamp();
                }

                if (declaredLength.HasValue && ms.Length != declaredLength.Value)
                    throw new IOException($"Incomplete H2 body: expected {declaredLength.Value}, got {ms.Length}");

                var reply = ms.ToArray();
                if (reply.Length > 0 && (reply.Length % 4) != 0)
                    throw new InvalidDataException($"Unaligned MTProto HTTP reply: {reply.Length}B");

                if (reply.Length == 4)
                {
                    int neg = BinaryPrimitives.ReadInt32LittleEndian(reply);
                    if (neg < 0)
                        throw new MtProtoTransportErrorException(neg, "HTTP 200 payload");
                }

                bool enqueue = false;
                lock (_stateLock)
                {
                    _lastProgressTicks = Stopwatch.GetTimestamp();
                    if (reply.Length > 0 && !_closed)
                    {
                        if (req.Packet is not null)
                        {
                            int prefixLen = Math.Min(24, reply.Length);
                            var prefix = reply.AsSpan(0, prefixLen);
                            if (req.Packet.LastReplyPrefix is null || !prefix.SequenceEqual(req.Packet.LastReplyPrefix))
                            {
                                req.Packet.LastReplyPrefix = prefix.ToArray();
                                req.Packet.Attempts = 0;
                            }
                        }

                        if (_readyReplyBytes + reply.Length <= MaxChannelBytes)
                        {
                            _readyReplyBytes += reply.Length;
                            enqueue = true;
                        }
                        else
                        {
                            throw new IOException("H2 channel reply queue byte limit reached");
                        }
                    }
                }

                if (enqueue)
                    await _replyQueue.Writer.WriteAsync(reply, _channelCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (req.CancelledByRotation || _closed)
            {
                // Штатная отмена одного зависшего слота или закрытие канала — не считается аварией!
            }
            catch (MtProtoTransportErrorException tex)
            {
                Volatile.Write(ref _transportErrorCode, tex.Code);
                _log(LogLevel.Warning, "TG-H2", $"DC{_effectiveDc}m MTProto transport error {tex.Code} ({_domain}).");
                CloseChannel();
            }
            catch (Exception ex)
            {
                if (!req.CancelledByRotation && !_closed)
                {
                    _failedWithH2Error = true;
                    _owner.MarkHostCooldown(_domain, _lane);
                    _log(LogLevel.Warning, "TG-H2", $"DC{_effectiveDc}m H2 ошибка потока ({_domain}): {ex.GetBaseException().Message}");
                    CloseChannel();
                }
            }
            finally
            {
                _lane.ReleaseReplyBytes(bufferedLaneBytes);
                FinishRequest(req);
            }
        }

        private void FinishRequest(InflightRequest req)
        {
            List<TaskCompletionSource<bool>>? toWake = null;
            bool removed;

            lock (_stateLock)
            {
                removed = _pending.Remove(req);
                if (removed)
                {
                    _pendingBytes = Math.Max(0, _pendingBytes - req.ByteLength);
                    _replayPending.Remove(req);
                    if (req.Packet is not null)
                    {
                        req.Packet.Originals.Remove(req);
                        if (ReferenceEquals(req.Packet.PendingReplay, req))
                            req.Packet.PendingReplay = null;
                    }

                    if (_capWaiters.Count > 0)
                    {
                        toWake = [.. _capWaiters];
                        _capWaiters.Clear();
                    }
                }
            }

            if (removed)
            {
                _lane.Release(req.ByteLength);
                if (toWake is not null)
                {
                    foreach (var w in toWake)
                        w.TrySetResult(true);
                }

                SignalRecoveryIfIdle();
            }

            try { req.Cts.Dispose(); } catch { }
        }

        /// <summary>
        /// Периодический цикл Replay/Poll-восстановления и ротации зависших слотов загрузки:
        /// — если все 8 слотов заняты старыми запросами без ответа (&gt;=3с), отменяет один старый запрос и помечает его для replay;
        /// — если ответ Telegram задержался (&gt;=3с после отправки) или канал простаивает &gt;=1с после последнего пакета,
        ///   повторно отправляет зашифрованный MTProto-пакет, вытягивая зависшие чанки upload.file с сервера Telegram!
        /// </summary>
        private async Task RecoverLoopAsync(CancellationToken ct)
        {
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        await _recoverySignal.WaitAsync(ReplayCheckInterval, ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }

                    if (_closed || ct.IsCancellationRequested)
                        break;

                    long nowTicks = Stopwatch.GetTimestamp();

                    // 1. Capacity rotation: если Upload ждёт слота, освобождаем самый старый зависший слот (>= 3с без ответа)
                    TryRotateStuckUploadSlot(nowTicks);

                    // 2. Replay/Poll: выбираем кандидат на повторную отправку, чтобы вытянуть отложенные ответы Telegram
                    byte[]? bodyToReplay = null;
                    InflightRequest? replayToReplace = null;

                    lock (_stateLock)
                    {
                        if (_closed || _readyReplyBytes > 0 || _deliveringNative || _replayHistory.Count == 0)
                            continue;

                        var ordered = _replayHistory
                            .OrderBy(e => !IsOverdueOriginalLocked(e, nowTicks))
                            .ThenBy(e => IsOverdueOriginalLocked(e, nowTicks) ? e.Sequence : -e.Sequence)
                            .ToList();

                        foreach (var entry in ordered)
                        {
                            if (!IsReplayDueLocked(entry, nowTicks))
                                continue;

                            var replace = entry.PendingReplay;
                            if (replace is null && _replayPending.Count >= MaxChannelReplays)
                            {
                                replace = _replayPending.FirstOrDefault(r => !r.ReceivingBody);
                                if (replace is null)
                                    continue;
                            }

                            if (replace is not null)
                            {
                                if (replace.ReceivingBody || replace.SentTicks == 0
                                    || Elapsed(replace.SentTicks, nowTicks) < ReplaySlotRotationDelay)
                                {
                                    continue;
                                }

                                replayToReplace = replace;
                                replace.CancelledByRotation = true;
                            }

                            bodyToReplay = entry.Body;
                            break;
                        }
                    }

                    if (replayToReplace is not null)
                    {
                        try { replayToReplace.Cts.Cancel(); } catch { }
                        if (replayToReplace.WorkerTask is not null)
                        {
                            try { await Task.WhenAny(replayToReplace.WorkerTask, Task.Delay(500, ct)).ConfigureAwait(false); } catch { }
                        }
                    }

                    if (bodyToReplay is not null)
                    {
                        try
                        {
                            await SendPacketAsync(bodyToReplay, replay: true, ct).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }
                        catch
                        {
                            // Ошибка replay обработается в ExecuteRequestAsync
                        }
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Штатная остановка
            }
        }

        private void TryRotateStuckUploadSlot(long nowTicks)
        {
            InflightRequest? victim = null;
            lock (_stateLock)
            {
                if (_closed || !_uploadWaitingCapacity)
                    return;

                bool channelFull = _pending.Count >= MaxChannelRequests || _pendingBytes + _uploadWaitBytes > MaxChannelBytes;
                bool laneFull = !_lane.HasCapacity(_uploadWaitBytes);
                if (!channelFull && !laneFull)
                    return;

                // Приоритет на освобождение: сначала старые replay-запросы, затем самые старые оригиналы (>= 3с после отправки, не принимающие тело)
                victim = _pending
                    .Where(r => !r.ReceivingBody && r.SentTicks > 0 && Elapsed(r.SentTicks, nowTicks) >= ReplayRequestDelay)
                    .OrderBy(r => !r.IsReplay)
                    .ThenBy(r => r.SentTicks)
                    .FirstOrDefault();

                if (victim is null)
                    return;

                if (!victim.IsReplay && victim.Packet is not null && Elapsed(victim.Packet.SentAtTicks, nowTicks) <= ReplayMaxAge)
                    victim.Packet.Retired = true;

                victim.CancelledByRotation = true;
            }

            try { victim.Cts.Cancel(); } catch { }
        }

        private ReplayPacket? FindReplayPacketLocked(byte[] body)
        {
            for (int i = _replayHistory.Count - 1; i >= 0; i--)
            {
                if (_replayHistory[i].Body.AsSpan().SequenceEqual(body))
                    return _replayHistory[i];
            }

            return null;
        }

        private ReplayPacket? RememberPacketLocked(byte[] body, long nowTicks)
        {
            if (body.Length < 24 || body.Length > ReplayHistoryBytes)
                return null;

            // Не кэшируем незашифрованные пакеты (auth_key_id == 0: req_pq, req_DH_params и т.д.)
            if (BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(0, 8)) == 0)
                return null;

            var keySpan = body.AsSpan(0, 8);
            if (_replayAuthKeyId is null || !keySpan.SequenceEqual(_replayAuthKeyId))
            {
                _replayHistory.Clear();
                _replayAuthKeyId = keySpan.ToArray();
            }

            var existing = FindReplayPacketLocked(body);
            if (existing is not null)
                return existing;

            var packet = new ReplayPacket
            {
                SentAtTicks = nowTicks,
                Body = body,
                Sequence = ++_requestSeq
            };
            _replayHistory.Add(packet);
            return packet;
        }

        private void TrimHistoryLocked(long nowTicks)
        {
            int retainedBytes = 0;
            foreach (var p in _replayHistory)
                retainedBytes += p.Body.Length;

            while (_replayHistory.Count > ReplayHistoryPackets || retainedBytes > ReplayHistoryBytes)
            {
                var victim = _replayHistory.FirstOrDefault(e =>
                    e.Originals.Count == 0
                    && !(e.Retired && e.Attempts < ReplayMaxAttempts && Elapsed(e.SentAtTicks, nowTicks) <= ReplayMaxAge))
                    ?? _replayHistory[0];

                _replayHistory.Remove(victim);
                retainedBytes -= victim.Body.Length;
            }
        }

        private bool IsOverdueOriginalLocked(ReplayPacket entry, long nowTicks)
        {
            if (entry.Retired)
                return true;

            foreach (var orig in entry.Originals)
            {
                if (!orig.ReceivingBody && orig.SentTicks > 0 && Elapsed(orig.SentTicks, nowTicks) >= ReplayRequestDelay)
                    return true;
            }

            return false;
        }

        private int GetReplayLimitLocked(ReplayPacket entry)
        {
            bool eligible = entry.Originals.Count > 0
                || entry.Retired
                || (_replayHistory.Count > 0 && ReferenceEquals(entry, _replayHistory[^1]));
            return eligible ? ReplayMaxAttempts : 0;
        }

        private bool IsReplayDueLocked(ReplayPacket entry, long nowTicks)
        {
            var age = Elapsed(entry.SentAtTicks, nowTicks);
            if (age < TimeSpan.Zero || age > ReplayMaxAge)
                return false;
            if (entry.Attempts >= GetReplayLimitLocked(entry))
                return false;
            if (_readyReplyBytes > 0 || _deliveringNative)
                return false;
            if (entry.Originals.Any(o => o.ReceivingBody))
                return false;
            if (entry.PendingReplay is { ReceivingBody: true })
                return false;
            if (entry.Replayed && Elapsed(entry.LastAttemptTicks, nowTicks) < ReplayRetryDelay)
                return false;
            if (IsOverdueOriginalLocked(entry, nowTicks))
                return true;

            // Idle-poll только для последнего пакета, когда нет других активных запросов
            if (_replayHistory.Count == 0 || !ReferenceEquals(entry, _replayHistory[^1]))
                return false;
            if (_pending.Any(r => !ReferenceEquals(r, entry.PendingReplay)))
                return false;
            if (Elapsed(_lastProgressTicks, nowTicks) < ReplayIdleDelay)
                return false;

            return true;
        }

        private void SignalRecoveryIfIdle()
        {
            bool shouldSignal;
            lock (_stateLock)
                shouldSignal = !_closed && _pending.Count == 0 && _readyReplyBytes == 0 && !_deliveringNative;

            if (shouldSignal)
                TrySignalRecovery();
        }

        private void TrySignalRecovery()
        {
            try
            {
                if (_recoverySignal.CurrentCount == 0)
                    _recoverySignal.Release();
            }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private void CloseChannel()
        {
            List<TaskCompletionSource<bool>>? toWake = null;
            lock (_stateLock)
            {
                if (_closed)
                    return;
                _closed = true;
                if (_capWaiters.Count > 0)
                {
                    toWake = [.. _capWaiters];
                    _capWaiters.Clear();
                }
            }

            _replyQueue.Writer.TryComplete();
            try { _channelCts.Cancel(); } catch { }
            TrySignalRecovery();

            if (toWake is not null)
            {
                foreach (var w in toWake)
                    w.TrySetResult(false);
            }
        }

        private async Task CancelAllInflightAsync()
        {
            InflightRequest[] snapshot;
            lock (_stateLock)
                snapshot = [.. _pending];

            foreach (var r in snapshot)
            {
                try { r.Cts.Cancel(); } catch { }
            }

            var tasks = snapshot.Select(r => r.WorkerTask).Where(t => t is not null).Cast<Task>().ToArray();
            if (tasks.Length > 0)
            {
                try { await Task.WhenAny(Task.WhenAll(tasks), Task.Delay(1500)).ConfigureAwait(false); } catch { }
            }
        }

        private static TimeSpan Elapsed(long startTicks, long endTicks) =>
            TimeSpan.FromSeconds(Math.Max(0, endTicks - startTicks) / (double)Stopwatch.Frequency);

        public void Dispose()
        {
            CloseChannel();
            try { _channelCts.Dispose(); } catch { }
            try { _sendGate.Dispose(); } catch { }
            try { _recoverySignal.Dispose(); } catch { }
        }
    }

    private sealed class TrackingByteArrayContent : HttpContent
    {
        private readonly byte[] _bytes;
        private readonly Action _onSent;

        public TrackingByteArrayContent(byte[] bytes, Action onSent)
        {
            _bytes = bytes;
            _onSent = onSent;
            Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(_bytes).ConfigureAwait(false);
            _onSent();
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            await stream.WriteAsync(_bytes, cancellationToken).ConfigureAwait(false);
            _onSent();
        }

        protected override bool TryComputeLength(out long length)
        {
            length = _bytes.Length;
            return true;
        }
    }
}
