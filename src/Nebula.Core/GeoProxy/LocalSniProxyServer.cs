using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Nebula.Core.PacketEngine;

namespace Nebula.Core.GeoProxy;

/// <summary>
/// Прозрачный локальный Layer-4 TLS SNI-роутер (127.0.0.2:443 + опционально :80) БЕЗ MITM-сертификатов:
/// перехватывает соединения от ЛЮБЫХ десктопных приложений, IDE и CLI (Antigravity, Gemini App, ChatGPT Desktop,
/// Claude Desktop, Cursor, VS Code Copilot, Python/Node SDK), читает открытый SNI из TLS ClientHello
/// и передаёт исходный зашифрованный TLS-поток байт-в-байт через зарубежный узел (SOCKS5/HTTP).
/// Сохраняет 100% нативный JA3/JA4 отпечаток, HTTP/2, gRPC и Certificate Pinning!
/// </summary>
public sealed class LocalSniProxyServer : IDisposable
{
    public delegate Task<(TcpClient UpstreamTcp, Stream UpstreamStream)?> ConnectUpstreamAsync(string targetHost, int targetPort, CancellationToken ct);

    private readonly IPAddress _bindIp;
    private readonly int _httpsPort;
    private readonly int _httpPort;
    private readonly ConnectUpstreamAsync _connectUpstream;
    private readonly Action<long>? _onBytesTransferred;
    private readonly Action? _onConnectionStarted;
    private readonly Action? _onConnectionEnded;

    private TcpListener? _httpsListener;
    private TcpListener? _httpListener;
    private CancellationTokenSource? _cts;
    private Task? _httpsLoop;
    private Task? _httpLoop;

    public bool IsRunning => _httpsListener is not null;
    public int BoundHttpsPort => _httpsPort;

    public LocalSniProxyServer(
        IPAddress bindIp,
        int httpsPort,
        int httpPort,
        ConnectUpstreamAsync connectUpstream,
        Action<long>? onBytesTransferred = null,
        Action? onConnectionStarted = null,
        Action? onConnectionEnded = null)
    {
        _bindIp = bindIp;
        _httpsPort = httpsPort;
        _httpPort = httpPort;
        _connectUpstream = connectUpstream;
        _onBytesTransferred = onBytesTransferred;
        _onConnectionStarted = onConnectionStarted;
        _onConnectionEnded = onConnectionEnded;
    }

    public (bool Ok, string Message) Start()
    {
        Stop();
        try
        {
            _httpsListener = new TcpListener(_bindIp, _httpsPort);
            _httpsListener.Start();

            if (_httpPort > 0)
            {
                try
                {
                    _httpListener = new TcpListener(_bindIp, _httpPort);
                    _httpListener.Start();
                }
                catch
                {
                    // Порт 80 опционален (если занят IIS/веб-сервером, порт 443 всё равно полностью работает!)
                    _httpListener = null;
                }
            }

            _cts = new CancellationTokenSource();
            _httpsLoop = Task.Run(() => AcceptLoopAsync(_httpsListener, isTls: true, _cts.Token));
            if (_httpListener is not null)
                _httpLoop = Task.Run(() => AcceptLoopAsync(_httpListener, isTls: false, _cts.Token));

            return (true, $"Прозрачный SNI-роутер запущен на {_bindIp}:{_httpsPort} (без MITM, 100% нативный TLS/gRPC).");
        }
        catch (Exception ex)
        {
            Stop();
            return (false, $"Не удалось занять {_bindIp}:{_httpsPort}: {ex.GetBaseException().Message}");
        }
    }

    public void Stop()
    {
        var cts = Interlocked.Exchange(ref _cts, null);
        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }

        var l443 = Interlocked.Exchange(ref _httpsListener, null);
        if (l443 is not null) { try { l443.Stop(); } catch { } }

        var l80 = Interlocked.Exchange(ref _httpListener, null);
        if (l80 is not null) { try { l80.Stop(); } catch { } }

        _httpsLoop = null;
        _httpLoop = null;
    }

    private async Task AcceptLoopAsync(TcpListener listener, bool isTls, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch { break; }

            client.NoDelay = true;
            _ = Task.Run(() => isTls
                ? HandleTlsClientAsync(client, ct)
                : HandleHttpClientAsync(client, ct), CancellationToken.None);
        }
    }

    private async Task HandleTlsClientAsync(TcpClient client, CancellationToken ct)
    {
        _onConnectionStarted?.Invoke();
        try
        {
            using var _clientGuard = client;
            await using var clientStream = client.GetStream();

            var initial = await ReadTlsClientHelloAsync(clientStream, ct).ConfigureAwait(false);
            if (initial is null || initial.Length < 43)
                return;

            if (!PacketParser.TryExtractTlsSni(initial, out var sni, out _, out _) || string.IsNullOrWhiteSpace(sni))
                return;

            var conn = await _connectUpstream(sni, 443, ct).ConfigureAwait(false);
            if (conn is null)
                return;

            using var _upGuard = conn.Value.UpstreamTcp;
            await using var upStream = conn.Value.UpstreamStream;

            // Отправляем ИСХОДНЫЙ ClientHello байт-в-байт без каких-либо изменений (zero MITM, native JA3/JA4/ALPN!)
            await upStream.WriteAsync(initial, ct).ConfigureAwait(false);
            await upStream.FlushAsync(ct).ConfigureAwait(false);
            _onBytesTransferred?.Invoke(initial.Length);

            await RelayBidirectionalAsync(clientStream, upStream, ct).ConfigureAwait(false);
        }
        catch { }
        finally
        {
            _onConnectionEnded?.Invoke();
        }
    }

    private async Task HandleHttpClientAsync(TcpClient client, CancellationToken ct)
    {
        _onConnectionStarted?.Invoke();
        try
        {
            using var _clientGuard = client;
            await using var clientStream = client.GetStream();

            var buf = new byte[4096];
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            readCts.CancelAfter(TimeSpan.FromSeconds(5));
            int n = await clientStream.ReadAsync(buf, readCts.Token).ConfigureAwait(false);
            if (n < 16)
                return;

            var text = Encoding.ASCII.GetString(buf, 0, n);
            string? host = ExtractHttpHost(text);
            if (string.IsNullOrWhiteSpace(host))
                return;

            // Прокидываем HTTP через зарубежный узел (например, для штатного 301 -> HTTPS редиректа)
            var conn = await _connectUpstream(host, 80, ct).ConfigureAwait(false);
            if (conn is null)
                return;

            using var _upGuard = conn.Value.UpstreamTcp;
            await using var upStream = conn.Value.UpstreamStream;

            await upStream.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
            await upStream.FlushAsync(ct).ConfigureAwait(false);
            _onBytesTransferred?.Invoke(n);

            await RelayBidirectionalAsync(clientStream, upStream, ct).ConfigureAwait(false);
        }
        catch { }
        finally
        {
            _onConnectionEnded?.Invoke();
        }
    }

    /// <summary>Читает полный TLS ClientHello (поддерживает фрагментированный приход TCP-пакетов).</summary>
    private static async Task<byte[]?> ReadTlsClientHelloAsync(Stream stream, CancellationToken ct)
    {
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(TimeSpan.FromSeconds(6));

        var hdr = new byte[5];
        int got = 0;
        while (got < 5)
        {
            int n = await stream.ReadAsync(hdr.AsMemory(got, 5 - got), readCts.Token).ConfigureAwait(false);
            if (n == 0) return null;
            got += n;
        }

        if (hdr[0] != 0x16 || hdr[1] != 0x03)
            return null;

        int recLen = BinaryPrimitives.ReadUInt16BigEndian(hdr.AsSpan(3, 2));
        if (recLen < 38 || recLen > 16384)
            return null;

        var full = new byte[5 + recLen];
        hdr.CopyTo(full, 0);
        int offset = 5;
        while (offset < full.Length)
        {
            int n = await stream.ReadAsync(full.AsMemory(offset, full.Length - offset), readCts.Token).ConfigureAwait(false);
            if (n == 0) return null;
            offset += n;
        }

        return full;
    }

    private static string? ExtractHttpHost(string httpText)
    {
        foreach (var line in httpText.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
            {
                var h = line[5..].Trim();
                int colon = h.IndexOf(':');
                return colon > 0 ? h[..colon].Trim() : h;
            }
        }
        return null;
    }

    private async Task RelayBidirectionalAsync(Stream a, Stream b, CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var t1 = CopyLoopAsync(a, b, linked.Token);
        var t2 = CopyLoopAsync(b, a, linked.Token);
        await Task.WhenAny(t1, t2).ConfigureAwait(false);
        linked.Cancel();
        try { await Task.WhenAll(t1, t2).ConfigureAwait(false); } catch { }
    }

    private async Task CopyLoopAsync(Stream src, Stream dst, CancellationToken ct)
    {
        var buf = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            int n;
            while ((n = await src.ReadAsync(buf.AsMemory(0, buf.Length), ct).ConfigureAwait(false)) > 0)
            {
                await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                _onBytesTransferred?.Invoke(n);
            }
        }
        catch { }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    public void Dispose() => Stop();
}
