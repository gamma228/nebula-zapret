using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;

namespace Nebula.Core.Telegram;

/// <summary>Ошибка HTTP Upgrade при установлении WebSocket-соединения.</summary>
public sealed class WsHandshakeException : Exception
{
    public int StatusCode { get; }
    public string StatusLine { get; }
    public string? Location { get; }

    public WsHandshakeException(int statusCode, string statusLine, string? location = null)
        : base($"HTTP {statusCode}: {statusLine}")
    {
        StatusCode = statusCode;
        StatusLine = statusLine;
        Location = location;
    }
}

/// <summary>
/// Низкоуровневый RFC 6455 WebSocket-клиент поверх TcpClient + SslStream.
/// Поддерживает прямое подключение по IP с произвольным HTTP Host и отдельным TLS SNI (Domain Fronting),
/// а также режим HTTP:80 для CF Proxy/Worker.
/// </summary>
public sealed class RawWebSocketClient : IAsyncDisposable, IDisposable
{
    private const byte OpCont = 0x0;
    private const byte OpText = 0x1;
    private const byte OpBinary = 0x2;
    private const byte OpClose = 0x8;
    private const byte OpPing = 0x9;
    private const byte OpPong = 0xA;
    private const int MaxMessageLength = 16 * 1024 * 1024;

    private readonly TcpClient _tcp;
    private readonly Stream _stream;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly MemoryStream _fragBuffer = new();
    private volatile bool _closed;

    public bool IsClosed
    {
        get
        {
            if (_closed || !_tcp.Connected)
                return true;
            try
            {
                var sock = _tcp.Client;
                return sock is null || (sock.Poll(0, SelectMode.SelectRead) && sock.Available == 0);
            }
            catch
            {
                return true;
            }
        }
    }

    private RawWebSocketClient(TcpClient tcp, Stream stream)
    {
        _tcp = tcp;
        _stream = stream;
    }

    public static async Task<RawWebSocketClient> ConnectAsync(
        string connectHost,
        string httpHost,
        string path = MtProtoProtocol.WsPath,
        string? sni = null,
        bool secure = true,
        int bufferSize = 256 * 1024,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        var effectiveTimeout = timeout ?? TimeSpan.FromSeconds(8);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(effectiveTimeout);
        var token = timeoutCts.Token;

        var tcp = new TcpClient { NoDelay = true };
        try
        {
            tcp.ReceiveBufferSize = bufferSize;
            tcp.SendBufferSize = bufferSize;
        }
        catch
        {
            // Некоторые ОС ограничивают размер буфера сокета — не критично
        }

        Stream? stream = null;
        try
        {
            int port = secure ? 443 : 80;
            await tcp.ConnectAsync(connectHost, port, token).ConfigureAwait(false);
            stream = tcp.GetStream();

            if (secure)
            {
                bool isFronting = !string.IsNullOrWhiteSpace(sni)
                    && !string.Equals(sni, httpHost, StringComparison.OrdinalIgnoreCase);

                var ssl = new SslStream(
                    stream,
                    leaveInnerStreamOpen: false,
                    userCertificateValidationCallback: isFronting
                        ? (_, _, _, _) => true
                        : null);

                var sslOptions = new SslClientAuthenticationOptions
                {
                    TargetHost = string.IsNullOrWhiteSpace(sni) ? httpHost : sni,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ApplicationProtocols = [SslApplicationProtocol.Http11]
                };

                await ssl.AuthenticateAsClientAsync(sslOptions, token).ConfigureAwait(false);
                stream = ssl;
            }

            Span<byte> keyBytes = stackalloc byte[16];
            RandomNumberGenerator.Fill(keyBytes);
            string wsKey = Convert.ToBase64String(keyBytes);

            string req =
                $"GET {path} HTTP/1.1\r\n" +
                $"Host: {httpHost}\r\n" +
                $"Upgrade: websocket\r\n" +
                $"Connection: Upgrade\r\n" +
                $"Sec-WebSocket-Key: {wsKey}\r\n" +
                $"Sec-WebSocket-Version: 13\r\n" +
                $"Sec-WebSocket-Protocol: binary\r\n" +
                "\r\n";

            var reqBytes = Encoding.ASCII.GetBytes(req);
            await stream.WriteAsync(reqBytes, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);

            var responseLines = await ReadHttpHeadersAsync(stream, token).ConfigureAwait(false);
            if (responseLines.Count == 0)
                throw new WsHandshakeException(0, "empty response");

            var statusLine = responseLines[0];
            var parts = statusLine.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            int statusCode = parts.Length >= 2 && int.TryParse(parts[1], out int parsed) ? parsed : 0;

            if (statusCode == 101)
                return new RawWebSocketClient(tcp, stream);

            string? location = null;
            for (int i = 1; i < responseLines.Count; i++)
            {
                var line = responseLines[i];
                int colon = line.IndexOf(':');
                if (colon > 0 && line[..colon].Trim().Equals("location", StringComparison.OrdinalIgnoreCase))
                {
                    location = line[(colon + 1)..].Trim();
                    break;
                }
            }

            throw new WsHandshakeException(statusCode, statusLine, location);
        }
        catch
        {
            if (stream is not null)
            {
                try { stream.Dispose(); } catch { }
            }
            try { tcp.Dispose(); } catch { }
            throw;
        }
    }

    public async Task SendBinaryAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        if (_closed)
            throw new IOException("WebSocket closed.");

        var frame = BuildMaskedFrame(OpBinary, data.Span);
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_closed)
                throw new IOException("WebSocket closed.");

            await _stream.WriteAsync(frame, ct).ConfigureAwait(false);
            await _stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task SendBinaryBatchAsync(IReadOnlyList<byte[]> parts, CancellationToken ct = default)
    {
        if (_closed)
            throw new IOException("WebSocket closed.");
        if (parts.Count == 0)
            return;
        if (parts.Count == 1)
        {
            await SendBinaryAsync(parts[0], ct).ConfigureAwait(false);
            return;
        }

        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_closed)
                throw new IOException("WebSocket closed.");

            foreach (var part in parts)
            {
                var frame = BuildMaskedFrame(OpBinary, part);
                await _stream.WriteAsync(frame, ct).ConfigureAwait(false);
            }

            await _stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<byte[]?> ReceiveBinaryAsync(CancellationToken ct = default)
    {
        while (!_closed)
        {
            var (opcode, payload, fin) = await ReadFrameAsync(ct).ConfigureAwait(false);

            if (opcode == OpClose)
            {
                _closed = true;
                try
                {
                    var closePayload = payload.Length >= 2 ? payload.AsSpan(0, 2) : ReadOnlySpan<byte>.Empty;
                    var reply = BuildMaskedFrame(OpClose, closePayload);
                    await _writeLock.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        await _stream.WriteAsync(reply, ct).ConfigureAwait(false);
                        await _stream.FlushAsync(ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        _writeLock.Release();
                    }
                }
                catch
                {
                    // Закрытие от сервера — игнорируем ошибки ответного фрейма
                }

                return null;
            }

            if (opcode == OpPing)
            {
                try
                {
                    var pong = BuildMaskedFrame(OpPong, payload);
                    await _writeLock.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        await _stream.WriteAsync(pong, ct).ConfigureAwait(false);
                        await _stream.FlushAsync(ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        _writeLock.Release();
                    }
                }
                catch
                {
                    // Не критично
                }

                continue;
            }

            if (opcode == OpPong)
                continue;

            if (opcode is OpCont or OpText or OpBinary)
            {
                if (fin && _fragBuffer.Length == 0)
                    return payload;

                _fragBuffer.Write(payload, 0, payload.Length);
                if (_fragBuffer.Length > MaxMessageLength)
                    throw new IOException($"WS message too large: {_fragBuffer.Length} bytes");

                if (!fin)
                    continue;

                var message = _fragBuffer.ToArray();
                _fragBuffer.SetLength(0);
                return message;
            }
        }

        return null;
    }

    public async Task CloseAsync()
    {
        if (!_closed)
        {
            _closed = true;
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1.5));
                var frame = BuildMaskedFrame(OpClose, ReadOnlySpan<byte>.Empty);
                await _writeLock.WaitAsync(cts.Token).ConfigureAwait(false);
                try
                {
                    await _stream.WriteAsync(frame, cts.Token).ConfigureAwait(false);
                    await _stream.FlushAsync(cts.Token).ConfigureAwait(false);
                }
                finally
                {
                    _writeLock.Release();
                }
            }
            catch
            {
                // Закрываем сокет принудительно
            }
        }

        Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        await CloseAsync().ConfigureAwait(false);
    }

    public void Dispose()
    {
        _closed = true;
        try { _stream.Dispose(); } catch { }
        try { _tcp.Dispose(); } catch { }
        try { _fragBuffer.Dispose(); } catch { }
        try { _writeLock.Dispose(); } catch { }
    }

    private async Task<(byte Opcode, byte[] Payload, bool Fin)> ReadFrameAsync(CancellationToken ct)
    {
        var hdr = new byte[2];
        await ReadExactlyAsync(_stream, hdr, ct).ConfigureAwait(false);

        bool fin = (hdr[0] & 0x80) != 0;
        byte opcode = (byte)(hdr[0] & 0x0F);
        bool masked = (hdr[1] & 0x80) != 0;
        long length = hdr[1] & 0x7F;

        if (length == 126)
        {
            var ext = new byte[2];
            await ReadExactlyAsync(_stream, ext, ct).ConfigureAwait(false);
            length = BinaryPrimitives.ReadUInt16BigEndian(ext);
        }
        else if (length == 127)
        {
            var ext = new byte[8];
            await ReadExactlyAsync(_stream, ext, ct).ConfigureAwait(false);
            ulong ulen = BinaryPrimitives.ReadUInt64BigEndian(ext);
            if (ulen > MaxMessageLength)
                throw new IOException($"WS frame too large: {ulen} bytes");
            length = (long)ulen;
        }

        if (length > MaxMessageLength)
            throw new IOException($"WS frame too large: {length} bytes");

        byte[]? maskKey = null;
        if (masked)
        {
            maskKey = new byte[4];
            await ReadExactlyAsync(_stream, maskKey, ct).ConfigureAwait(false);
        }

        var payload = length == 0 ? [] : new byte[(int)length];
        if (length > 0)
        {
            await ReadExactlyAsync(_stream, payload, ct).ConfigureAwait(false);
            if (maskKey is not null)
                ApplyMaskInPlace(payload, maskKey);
        }

        return (opcode, payload, fin);
    }

    private static byte[] BuildMaskedFrame(byte opcode, ReadOnlySpan<byte> payload)
    {
        int len = payload.Length;
        int headerLen = len < 126 ? 6 : (len <= ushort.MaxValue ? 8 : 14);
        var frame = new byte[headerLen + len];

        frame[0] = (byte)(0x80 | opcode);
        int pos;
        if (len < 126)
        {
            frame[1] = (byte)(0x80 | len);
            pos = 2;
        }
        else if (len <= ushort.MaxValue)
        {
            frame[1] = 0x80 | 126;
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(2, 2), (ushort)len);
            pos = 4;
        }
        else
        {
            frame[1] = 0x80 | 127;
            BinaryPrimitives.WriteUInt64BigEndian(frame.AsSpan(2, 8), (ulong)len);
            pos = 10;
        }

        var maskSpan = frame.AsSpan(pos, 4);
        RandomNumberGenerator.Fill(maskSpan);
        pos += 4;

        for (int i = 0; i < len; i++)
            frame[pos + i] = (byte)(payload[i] ^ maskSpan[i & 3]);

        return frame;
    }

    private static void ApplyMaskInPlace(byte[] data, byte[] maskKey)
    {
        for (int i = 0; i < data.Length; i++)
            data[i] ^= maskKey[i & 3];
    }

    private static async Task ReadExactlyAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (read == 0)
                throw new EndOfStreamException("Unexpected EOF while reading WebSocket stream.");
            offset += read;
        }
    }

    private static async Task<List<string>> ReadHttpHeadersAsync(Stream stream, CancellationToken ct)
    {
        var lines = new List<string>();
        var lineBytes = new List<byte>(128);
        var single = new byte[1];

        while (lines.Count < 64)
        {
            lineBytes.Clear();
            while (lineBytes.Count < 8192)
            {
                int read = await stream.ReadAsync(single, ct).ConfigureAwait(false);
                if (read == 0)
                    break;

                if (single[0] == (byte)'\n')
                    break;

                if (single[0] != (byte)'\r')
                    lineBytes.Add(single[0]);
            }

            if (lineBytes.Count == 0)
                break;

            lines.Add(Encoding.UTF8.GetString(lineBytes.ToArray()).Trim());
        }

        return lines;
    }
}
