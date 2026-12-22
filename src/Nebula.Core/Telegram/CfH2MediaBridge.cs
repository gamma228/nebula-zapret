using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using Nebula.Core.Engine;

namespace Nebula.Core.Telegram;

/// <summary>
/// Нативный HTTP/2 ускоритель медиа-трафика Telegram на .NET 9 (POST https://kws{dc}.{cf-domain}/api).
/// Обходит троттлинг 149.154.167.220 и блокировки DC1/DC3/DC5 в РФ:
/// мультиплексирует до 8 параллельных MTProto-запросов (фото, гс, кружочки, видео, файлы)
/// по одному защищённому HTTP/2 соединению через Cloudflare с авто-переключением доменов при сбое.
/// </summary>
public sealed class CfH2MediaBridge : IDisposable
{
    public const int MaxNativePacketSize = 4 * 1024 * 1024;
    private const int MaxPlainPadding = 256;
    private const int MaxConcurrentStreamsPerChannel = 8;
    private static readonly TimeSpan DomainCooldown = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan PreflightCacheTtl = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan PreflightTimeout = TimeSpan.FromSeconds(4.5);
    private static readonly TimeSpan PostRequestTimeout = TimeSpan.FromSeconds(25);

    private readonly SocketsHttpHandler _handler;
    private readonly HttpClient _http;
    private readonly ConcurrentDictionary<(int Dc, string Domain), DateTimeOffset> _preflightOkUntil = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _domainCooldownUntil = new(StringComparer.OrdinalIgnoreCase);
    private readonly Action<LogLevel, string, string> _log;
    private long _h2Requests;
    private volatile bool _disposed;

    public long TotalH2Requests => Interlocked.Read(ref _h2Requests);

    public CfH2MediaBridge(Action<LogLevel, string, string>? log = null)
    {
        _log = log ?? ((_, _, _) => { });
        _handler = new SocketsHttpHandler
        {
            EnableMultipleHttp2Connections = true,
            InitialHttp2StreamWindowSize = 2 * 1024 * 1024, // 2 МБ окно HTTP/2 для быстрой загрузки видео/файлов
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(5),
            AutomaticDecompression = DecompressionMethods.None,
            AllowAutoRedirect = false,
            UseProxy = false
        };
        _http = new HttpClient(_handler, disposeHandler: false)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("Nebula-TG-H2/3.3");
    }

    public void ResetState()
    {
        _preflightOkUntil.Clear();
        _domainCooldownUntil.Clear();
        Interlocked.Exchange(ref _h2Requests, 0);
    }

    /// <summary>Выбирает первый живой CF-домен с подтверждённым HTTP/2 для указанного DC.</summary>
    public async Task<string?> AcquireReadyDomainAsync(
        int dc,
        IReadOnlyList<string> candidateDomains,
        CancellationToken ct)
    {
        int effectiveDc = dc == 203 ? 2 : dc;
        var now = DateTimeOffset.UtcNow;
        int attempts = 0;

        foreach (var domain in candidateDomains)
        {
            if (ct.IsCancellationRequested || attempts >= 5)
                break;

            if (_domainCooldownUntil.TryGetValue(domain, out var coolUntil) && now < coolUntil)
                continue;

            var cacheKey = (effectiveDc, domain);
            if (_preflightOkUntil.TryGetValue(cacheKey, out var okUntil) && now < okUntil)
                return domain;

            attempts++;
            if (await PreflightHttp2Async(effectiveDc, domain, ct).ConfigureAwait(false))
            {
                _preflightOkUntil[cacheKey] = DateTimeOffset.UtcNow + PreflightCacheTtl;
                _domainCooldownUntil.TryRemove(domain, out _);
                return domain;
            }

            _domainCooldownUntil[domain] = DateTimeOffset.UtcNow + DomainCooldown;
        }

        return null;
    }

    /// <summary>
    /// Двусторонний мост: читает MTProto-пакеты от Telegram Desktop, параллельно отправляет их
    /// через HTTP/2 POST https://kws{dc}.{domain}/api и возвращает ответы обратно клиенту.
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
        int effectiveDc = dc == 203 ? 2 : dc;
        string activeDomain = initialDomain;
        var domainLock = new object();

        using var channelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var token = channelCts.Token;

        using var inflightSlots = new SemaphoreSlim(MaxConcurrentStreamsPerChannel, MaxConcurrentStreamsPerChannel);
        using var clientWriteLock = new SemaphoreSlim(1, 1);
        var activeTasks = new ConcurrentDictionary<Task, byte>();

        try
        {
            while (!token.IsCancellationRequested)
            {
                var pkt = await TryReadNativePacketAsync(clientStream, crypto.ClientDecryptor, protoInt, token).ConfigureAwait(false);
                if (pkt is null)
                    break;

                addBytesUp(pkt.Value.WireBytes);
                var requestBody = pkt.Value.Body;

                await inflightSlots.WaitAsync(token).ConfigureAwait(false);

                Task? worker = null;
                worker = Task.Run(async () =>
                {
                    try
                    {
                        string currentDom;
                        lock (domainLock) currentDom = activeDomain;

                        var (ok, replyBody, transportErrorCode, usedDomain) =
                            await PostWithRetryAsync(effectiveDc, currentDom, requestBody, getCandidateDomains, token).ConfigureAwait(false);

                        if (!string.IsNullOrEmpty(usedDomain))
                        {
                            lock (domainLock) activeDomain = usedDomain;
                        }

                        if (!ok)
                        {
                            try { channelCts.Cancel(); } catch { }
                            return;
                        }

                        byte[] encoded;
                        if (transportErrorCode != 0)
                        {
                            encoded = EncodeNativeTransportError(transportErrorCode, protoInt);
                        }
                        else if (replyBody.Length == 0)
                        {
                            return;
                        }
                        else
                        {
                            encoded = EncodeNativeReply(replyBody, protoInt);
                        }

                        await clientWriteLock.WaitAsync(token).ConfigureAwait(false);
                        try
                        {
                            crypto.ClientEncryptor.Transform(encoded, encoded);
                            await clientStream.WriteAsync(encoded, token).ConfigureAwait(false);
                            await clientStream.FlushAsync(token).ConfigureAwait(false);
                            addBytesDown(encoded.Length);
                        }
                        finally
                        {
                            clientWriteLock.Release();
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        // Закрытие канала
                    }
                    catch (IOException)
                    {
                        try { channelCts.Cancel(); } catch { }
                    }
                    catch (Exception ex)
                    {
                        _log(LogLevel.Warning, "TG-H2", $"DC{effectiveDc}m H2 ошибка потока: {ex.GetBaseException().Message}");
                        try { channelCts.Cancel(); } catch { }
                    }
                    finally
                    {
                        inflightSlots.Release();
                        if (worker is not null)
                            activeTasks.TryRemove(worker, out _);
                    }
                }, CancellationToken.None);

                activeTasks[worker] = 0;
            }
        }
        catch (OperationCanceledException)
        {
            // Штатная остановка
        }
        catch (IOException)
        {
            // Клиент закрыл сокет
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _log(LogLevel.Warning, "TG-H2", $"DC{effectiveDc}m H2 разрыв чтения: {ex.GetBaseException().Message}");
        }
        finally
        {
            try { channelCts.Cancel(); } catch { }
            var remaining = activeTasks.Keys.ToArray();
            if (remaining.Length > 0)
            {
                try { await Task.WhenAny(Task.WhenAll(remaining), Task.Delay(1500)).ConfigureAwait(false); } catch { }
            }
        }
    }

    private async Task<bool> PreflightHttp2Async(int effectiveDc, string domain, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(PreflightTimeout);

            using var req = new HttpRequestMessage(HttpMethod.Head, $"https://kws{effectiveDc}.{domain}/api")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact
            };
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            int code = (int)resp.StatusCode;
            // Telegram nginx /api отвечает 501 (Not Implemented) на HEAD — это подтверждает живой HTTP/2 туннель до Telegram!
            return resp.Version.Major >= 2 && code is 200 or 400 or 404 or 405 or 501;
        }
        catch
        {
            return false;
        }
    }

    private async Task<(bool Ok, byte[] ReplyBody, int TransportErrorCode, string UsedDomain)> PostWithRetryAsync(
        int effectiveDc,
        string preferredDomain,
        byte[] body,
        Func<IReadOnlyList<string>> getCandidateDomains,
        CancellationToken ct)
    {
        var tryDomains = new List<string>(3) { preferredDomain };
        var now = DateTimeOffset.UtcNow;
        foreach (var cand in getCandidateDomains())
        {
            if (tryDomains.Count >= 3)
                break;
            if (string.Equals(cand, preferredDomain, StringComparison.OrdinalIgnoreCase))
                continue;
            if (_domainCooldownUntil.TryGetValue(cand, out var until) && now < until)
                continue;
            tryDomains.Add(cand);
        }

        foreach (var domain in tryDomains)
        {
            if (ct.IsCancellationRequested)
                break;

            Interlocked.Increment(ref _h2Requests);
            try
            {
                using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                reqCts.CancelAfter(PostRequestTimeout);

                using var content = new ByteArrayContent(body);
                content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

                using var req = new HttpRequestMessage(HttpMethod.Post, $"https://kws{effectiveDc}.{domain}/api")
                {
                    Version = HttpVersion.Version20,
                    VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                    Content = content
                };
                req.Headers.AcceptEncoding.ParseAdd("identity");

                using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, reqCts.Token).ConfigureAwait(false);
                int status = (int)resp.StatusCode;

                if (status is 403 or 404 or 429 or 444)
                    return (true, [], -status, domain);

                if (status != 200)
                {
                    _domainCooldownUntil[domain] = DateTimeOffset.UtcNow + DomainCooldown;
                    continue;
                }

                var ctHeader = resp.Content.Headers.ContentType?.MediaType ?? string.Empty;
                if (ctHeader.Contains("text/html", StringComparison.OrdinalIgnoreCase))
                {
                    _domainCooldownUntil[domain] = DateTimeOffset.UtcNow + DomainCooldown;
                    continue;
                }

                var replyBytes = await resp.Content.ReadAsByteArrayAsync(reqCts.Token).ConfigureAwait(false);
                if (replyBytes.Length > MaxNativePacketSize)
                    return (false, [], 0, domain);

                _domainCooldownUntil.TryRemove(domain, out _);
                return (true, replyBytes, 0, domain);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return (false, [], 0, domain);
            }
            catch
            {
                _domainCooldownUntil[domain] = DateTimeOffset.UtcNow + DomainCooldown;
            }
        }

        return (false, [], 0, preferredDomain);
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
            var outBuf = new byte[4 + body.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(0, 4), (uint)body.Length);
            body.CopyTo(outBuf.AsSpan(4));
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
        try { _http.Dispose(); } catch { }
        try { _handler.Dispose(); } catch { }
    }
}
