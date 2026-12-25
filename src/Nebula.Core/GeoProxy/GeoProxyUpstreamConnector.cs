using System.Buffers.Binary;
using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;

namespace Nebula.Core.GeoProxy;

/// <summary>
/// Нативный C# коннектор к зарубежным узлам SOCKS5 (RFC 1928/1929 с удалённым DNS ATYP=0x03 без утечки РФ DNS)
/// и HTTP/HTTPS CONNECT прокси, плюс живой тестер реального TLS 1.3 рукопожатия до www.tiktok.com.
/// </summary>
public static class GeoProxyUpstreamConnector
{
    /// <summary>Открывает туннель через указанный SOCKS5 / HTTP / HTTPS прокси к целевому host:port.</summary>
    public static async Task<(TcpClient Client, Stream TunnelStream)> ConnectThroughProxyAsync(
        GeoProxyEndpoint proxy,
        string targetHost,
        int targetPort,
        CancellationToken ct)
    {
        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync(proxy.Host, proxy.Port, ct).ConfigureAwait(false);
            Stream stream = tcp.GetStream();

            if (proxy.Scheme == UpstreamProxyScheme.Https)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = proxy.Host,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }, ct).ConfigureAwait(false);
                stream = ssl;
            }

            if (proxy.Scheme == UpstreamProxyScheme.Socks5)
                await PerformSocks5HandshakeAsync(stream, proxy, targetHost, targetPort, ct).ConfigureAwait(false);
            else
                await PerformHttpConnectHandshakeAsync(stream, proxy, targetHost, targetPort, ct).ConfigureAwait(false);

            return (tcp, stream);
        }
        catch
        {
            try { tcp.Dispose(); } catch { }
            throw;
        }
    }

    /// <summary>
    /// Реально проверяет, что зарубежный узел живой и открывает TLS 1.3 + HTTP ответ до указанного целевого хоста
    /// (например, gemini.google.com, chatgpt.com или www.tiktok.com), отсеивая 403/451/429 (забаненные/геоблок IP).
    /// </summary>
    public static Task<(bool Ok, int LatencyMs, string Reason)> ProbeTikTokAsync(
        GeoProxyEndpoint proxy,
        TimeSpan timeout,
        CancellationToken ct) =>
        ProbeHostTlsAsync(proxy, "www.tiktok.com", "/robots.txt", timeout, ct);

    public static async Task<(bool Ok, int LatencyMs, string Reason)> ProbeHostTlsAsync(
        GeoProxyEndpoint proxy,
        string targetHost,
        string path,
        TimeSpan timeout,
        CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        var sw = Stopwatch.StartNew();
        try
        {
            var (tcp, tunnel) = await ConnectThroughProxyAsync(proxy, targetHost, 443, cts.Token).ConfigureAwait(false);
            using (tcp)
            await using (tunnel)
            {
                await using var tls = new SslStream(tunnel, leaveInnerStreamOpen: true);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = targetHost,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }, cts.Token).ConfigureAwait(false);

                var reqBytes = Encoding.ASCII.GetBytes(
                    $"GET {path} HTTP/1.1\r\n" +
                    $"Host: {targetHost}\r\n" +
                    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n" +
                    "Accept: */*\r\n" +
                    "Connection: close\r\n\r\n");

                await tls.WriteAsync(reqBytes, cts.Token).ConfigureAwait(false);
                await tls.FlushAsync(cts.Token).ConfigureAwait(false);

                var respBuf = new byte[512];
                int read = await tls.ReadAsync(respBuf, cts.Token).ConfigureAwait(false);
                sw.Stop();
                if (read < 12)
                    return (false, (int)sw.ElapsedMilliseconds, $"Пустой ответ от {targetHost}");

                var header = Encoding.ASCII.GetString(respBuf, 0, read);
                if (!header.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
                    return (false, (int)sw.ElapsedMilliseconds, "Некорректный HTTP-ответ");

                int sp1 = header.IndexOf(' ');
                if (sp1 > 0 && sp1 + 4 <= header.Length && int.TryParse(header.AsSpan(sp1 + 1, 3), out int code))
                {
                    // 200..399 или 404 доказывают сквозной TLS-туннель без гео-бана (403/451/429 отбрасываем!)
                    if (code is >= 200 and < 400 or 404)
                        return (true, Math.Max(1, (int)sw.ElapsedMilliseconds), $"HTTP {code}");

                    return (false, (int)sw.ElapsedMilliseconds, $"{targetHost} отклонил узел (HTTP {code})");
                }

                return (false, (int)sw.ElapsedMilliseconds, "Не удалось прочитать статус HTTP");
            }
        }
        catch (OperationCanceledException)
        {
            return (false, (int)sw.ElapsedMilliseconds, "Таймаут");
        }
        catch (Exception ex)
        {
            return (false, (int)sw.ElapsedMilliseconds, ex.GetBaseException().Message);
        }
    }

    private static async Task PerformSocks5HandshakeAsync(
        Stream stream,
        GeoProxyEndpoint proxy,
        string targetHost,
        int targetPort,
        CancellationToken ct)
    {
        bool hasAuth = !string.IsNullOrEmpty(proxy.Username);
        byte[] greeting = hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00];
        await stream.WriteAsync(greeting, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var methodResp = new byte[2];
        await ReadExactAsync(stream, methodResp, ct).ConfigureAwait(false);
        if (methodResp[0] != 0x05)
            throw new IOException("Прокси не поддерживает SOCKS5.");

        if (methodResp[1] == 0x02)
        {
            if (!hasAuth)
                throw new IOException("SOCKS5 прокси требует логин и пароль.");

            var userBytes = Encoding.UTF8.GetBytes(proxy.Username ?? string.Empty);
            var passBytes = Encoding.UTF8.GetBytes(proxy.Password ?? string.Empty);
            if (userBytes.Length > 255 || passBytes.Length > 255)
                throw new IOException("Слишком длинные учётные данные SOCKS5.");

            var authReq = new byte[3 + userBytes.Length + passBytes.Length];
            authReq[0] = 0x01;
            authReq[1] = (byte)userBytes.Length;
            userBytes.CopyTo(authReq, 2);
            authReq[2 + userBytes.Length] = (byte)passBytes.Length;
            passBytes.CopyTo(authReq, 3 + userBytes.Length);
            await stream.WriteAsync(authReq, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);

            var authResp = new byte[2];
            await ReadExactAsync(stream, authResp, ct).ConfigureAwait(false);
            if (authResp[1] != 0x00)
                throw new IOException("SOCKS5: неверный логин или пароль.");
        }
        else if (methodResp[1] != 0x00)
        {
            throw new IOException($"SOCKS5 отклонил метод авторизации (0x{methodResp[1]:X2}).");
        }

        // CONNECT с ATYP=0x03 (доменное имя резолвится на стороне зарубежного прокси — ноль утечек РФ DNS!)
        var hostBytes = Encoding.ASCII.GetBytes(targetHost);
        if (hostBytes.Length > 255)
            throw new IOException("Слишком длинное имя хоста.");

        var connectReq = new byte[4 + 1 + hostBytes.Length + 2];
        connectReq[0] = 0x05;
        connectReq[1] = 0x01; // CONNECT
        connectReq[2] = 0x00;
        connectReq[3] = 0x03; // DOMAINNAME
        connectReq[4] = (byte)hostBytes.Length;
        hostBytes.CopyTo(connectReq, 5);
        BinaryPrimitives.WriteUInt16BigEndian(connectReq.AsSpan(5 + hostBytes.Length, 2), (ushort)targetPort);

        await stream.WriteAsync(connectReq, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var hdr = new byte[4];
        await ReadExactAsync(stream, hdr, ct).ConfigureAwait(false);
        if (hdr[0] != 0x05 || hdr[1] != 0x00)
            throw new IOException($"SOCKS5 CONNECT ошибка (код 0x{hdr[1]:X2}).");

        int remain = hdr[3] switch
        {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => await ReadSingleByteAsync(stream, ct).ConfigureAwait(false) + 2,
            _ => throw new IOException($"SOCKS5 неизвестный ATYP 0x{hdr[3]:X2}.")
        };
        var discard = new byte[remain];
        await ReadExactAsync(stream, discard, ct).ConfigureAwait(false);
    }

    private static async Task PerformHttpConnectHandshakeAsync(
        Stream stream,
        GeoProxyEndpoint proxy,
        string targetHost,
        int targetPort,
        CancellationToken ct)
    {
        var sb = new StringBuilder(256);
        sb.Append($"CONNECT {targetHost}:{targetPort} HTTP/1.1\r\n");
        sb.Append($"Host: {targetHost}:{targetPort}\r\n");
        sb.Append("Proxy-Connection: Keep-Alive\r\n");
        if (!string.IsNullOrEmpty(proxy.Username))
        {
            var token = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{proxy.Username}:{proxy.Password ?? string.Empty}"));
            sb.Append($"Proxy-Authorization: Basic {token}\r\n");
        }
        sb.Append("\r\n");

        var reqBytes = Encoding.ASCII.GetBytes(sb.ToString());
        await stream.WriteAsync(reqBytes, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var headerBuf = new byte[4096];
        int total = 0;
        while (total < headerBuf.Length)
        {
            int n = await stream.ReadAsync(headerBuf.AsMemory(total, 1), ct).ConfigureAwait(false);
            if (n == 0)
                throw new IOException("HTTP-прокси закрыл соединение при CONNECT.");
            total += n;
            if (total >= 4
                && headerBuf[total - 4] == '\r' && headerBuf[total - 3] == '\n'
                && headerBuf[total - 2] == '\r' && headerBuf[total - 1] == '\n')
                break;
        }

        var respText = Encoding.ASCII.GetString(headerBuf, 0, total);
        var firstLine = respText.Split('\n', 2)[0].Trim();
        if (!firstLine.Contains(" 200", StringComparison.Ordinal))
            throw new IOException($"HTTP-прокси отклонил CONNECT: {firstLine}");
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (n == 0)
                throw new IOException("Прокси преждевременно закрыл соединение.");
            offset += n;
        }
    }

    private static async Task<int> ReadSingleByteAsync(Stream stream, CancellationToken ct)
    {
        var b = new byte[1];
        await ReadExactAsync(stream, b, ct).ConfigureAwait(false);
        return b[0];
    }
}
