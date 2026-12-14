using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Nebula.Core.Telegram;

/// <summary>Разобранный клиентский MTProto obfuscated2 handshake.</summary>
public sealed record ParsedClientHandshake(
    int DcId,
    bool IsMedia,
    bool IsTestDc,
    uint ProtoInt,
    byte[] ProtoTag,
    byte[] ClientDecPrekeyAndIv);

/// <summary>Контекст шифрования для двустороннего re-encryption между клиентом и Telegram DC.</summary>
public sealed class MtProtoCryptoContext : IDisposable
{
    public AesCtrStream ClientDecryptor { get; }
    public AesCtrStream ClientEncryptor { get; }
    public AesCtrStream TelegramEncryptor { get; }
    public AesCtrStream TelegramDecryptor { get; }

    public MtProtoCryptoContext(
        AesCtrStream clientDecryptor,
        AesCtrStream clientEncryptor,
        AesCtrStream telegramEncryptor,
        AesCtrStream telegramDecryptor)
    {
        ClientDecryptor = clientDecryptor;
        ClientEncryptor = clientEncryptor;
        TelegramEncryptor = telegramEncryptor;
        TelegramDecryptor = telegramDecryptor;
    }

    public void Dispose()
    {
        ClientDecryptor.Dispose();
        ClientEncryptor.Dispose();
        TelegramEncryptor.Dispose();
        TelegramDecryptor.Dispose();
    }
}

/// <summary>
/// Реализация MTProto obfuscated2 handshake, генерации relay init,
/// деления TCP-потока на отдельные MTProto-фреймы для WebSocket и таблиц Telegram DC.
/// </summary>
public static class MtProtoProtocol
{
    public const int HandshakeLength = 64;
    public const int SkipLength = 8;
    public const int PrekeyLength = 32;
    public const int IvLength = 16;
    public const int ProtoTagPos = 56;
    public const int DcIdxPos = 60;

    public const uint ProtoAbridged = 0xEFEFEFEF;
    public const uint ProtoIntermediate = 0xEEEEEEEE;
    public const uint ProtoPaddedIntermediate = 0xDDDDDDDD;

    public static readonly byte[] ProtoTagAbridged = [0xEF, 0xEF, 0xEF, 0xEF];
    public static readonly byte[] ProtoTagIntermediate = [0xEE, 0xEE, 0xEE, 0xEE];
    public static readonly byte[] ProtoTagSecure = [0xDD, 0xDD, 0xDD, 0xDD];

    public const string WsPath = "/apiws";
    public const string WsPathTest = "/apiws_test";

    public const string CfProxyDomainsUrl =
        "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";

    /// <summary>Стандартные IP дата-центров Telegram (production).</summary>
    public static readonly IReadOnlyDictionary<int, string> DcDefaultIps = new Dictionary<int, string>
    {
        [1] = "149.154.175.50",
        [2] = "149.154.167.51",
        [3] = "149.154.175.100",
        [4] = "149.154.167.91",
        [5] = "149.154.171.5",
        [203] = "91.105.192.100"
    };

    /// <summary>Названия локаций дата-центров Telegram.</summary>
    public static readonly IReadOnlyDictionary<int, string> DcLocations = new Dictionary<int, string>
    {
        [1] = "DC1 · Майами (US)",
        [2] = "DC2 · Амстердам (EU)",
        [3] = "DC3 · Майами (US)",
        [4] = "DC4 · Амстердам (EU)",
        [5] = "DC5 · Сингапур (SG)"
    };

    /// <summary>Тестовые IP дата-центров Telegram.</summary>
    public static readonly IReadOnlyDictionary<int, string> DcTestIps = new Dictionary<int, string>
    {
        [1] = "149.154.175.10",
        [2] = "149.154.167.40",
        [3] = "149.154.175.117"
    };

    private static readonly string[] EncodedCfProxyDomains =
    [
        "virkgj.com",
        "vmmzovy.com",
        "mkuosckvso.com",
        "zaewayzmplad.com",
        "twdmbzcm.com",
        "awzwsldi.com",
        "clngqrflngqin.com",
        "tjacxbqtj.com",
        "bxaxtxmrw.com",
        "dmohrsgmohcrwb.com",
        "vwbmtmoi.com",
        "khgrre.com",
        "ulihssf.com",
        "tmhqsdqmfpmk.com",
        "xwuwoqbm.com",
        "orgcnunpj.com",
        "zhkuldz.com",
        "zypoljnslxa.com",
        "efabnxaowuzs.com",
        "zaftuzsftqdq.com"
    ];

    public static IReadOnlyList<string> DefaultCfProxyDomains { get; } =
        EncodedCfProxyDomains.Select(DecodeCfProxyDomain).ToArray();

    public static string DecodeCfProxyDomain(string encoded)
    {
        if (string.IsNullOrWhiteSpace(encoded) || !encoded.EndsWith(".com", StringComparison.Ordinal))
            return encoded.Trim();

        var prefix = encoded[..^4];
        int shift = prefix.Count(char.IsLetter);
        var chars = new char[prefix.Length];
        for (int i = 0; i < prefix.Length; i++)
        {
            char c = prefix[i];
            if (char.IsLetter(c))
            {
                char baseChar = c > '`' ? 'a' : 'A';
                int offset = ((c - baseChar - shift) % 26 + 26) % 26;
                chars[i] = (char)(baseChar + offset);
            }
            else
            {
                chars[i] = c;
            }
        }

        return new string(chars) + ".co.uk";
    }

    public static IReadOnlyList<string> GetWsDomains(int dc, bool isMedia)
    {
        int effectiveDc = dc == 203 ? 2 : dc;
        return isMedia
            ? [$"kws{effectiveDc}-1.web.telegram.org", $"kws{effectiveDc}.web.telegram.org"]
            : [$"kws{effectiveDc}.web.telegram.org"];
    }

    public static string GenerateRandomSecretHex()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public static bool TryParseSecret(string? hex, out byte[] secretBytes)
    {
        secretBytes = [];
        if (string.IsNullOrWhiteSpace(hex))
            return false;

        var clean = hex.Trim();
        if (clean.StartsWith("dd", StringComparison.OrdinalIgnoreCase) && clean.Length == 34)
            clean = clean[2..];

        if (clean.Length != 32)
            return false;

        try
        {
            secretBytes = Convert.FromHexString(clean);
            return secretBytes.Length == 16;
        }
        catch
        {
            return false;
        }
    }

    public static string BuildTelegramProxyLink(string host, int port, string secretHex)
    {
        var normalizedSecret = secretHex.Trim().ToLowerInvariant();
        if (normalizedSecret.StartsWith("dd", StringComparison.Ordinal) && normalizedSecret.Length == 34)
            normalizedSecret = normalizedSecret[2..];

        var linkHost = ResolveLinkHost(host);
        return $"tg://proxy?server={linkHost}&port={port}&secret=dd{normalizedSecret}";
    }

    public static string ResolveLinkHost(string host)
    {
        if (!string.Equals(host, "0.0.0.0", StringComparison.Ordinal))
            return string.IsNullOrWhiteSpace(host) ? "127.0.0.1" : host.Trim();

        try
        {
            using var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            sock.Connect("8.8.8.8", 80);
            if (sock.LocalEndPoint is IPEndPoint ep)
                return ep.Address.ToString();
        }
        catch
        {
            // Fallback ниже
        }

        return "127.0.0.1";
    }

    /// <summary>Проверяет 64-байтный MTProto obfuscated2 init-пакет клиента по секрету прокси.</summary>
    public static ParsedClientHandshake? TryParseClientHandshake(ReadOnlySpan<byte> handshake, ReadOnlySpan<byte> secret, bool forceTestDc = false)
    {
        if (handshake.Length != HandshakeLength || secret.Length != 16)
            return null;

        var prekeyAndIv = handshake.Slice(SkipLength, PrekeyLength + IvLength);
        var prekey = prekeyAndIv[..PrekeyLength];
        var iv = prekeyAndIv[PrekeyLength..];

        Span<byte> keyInput = stackalloc byte[PrekeyLength + 16];
        prekey.CopyTo(keyInput);
        secret.CopyTo(keyInput[PrekeyLength..]);
        Span<byte> decKey = stackalloc byte[32];
        SHA256.HashData(keyInput, decKey);

        Span<byte> decrypted = stackalloc byte[HandshakeLength];
        using (var decryptor = new AesCtrStream(decKey, iv))
            decryptor.Transform(handshake, decrypted);

        var protoTag = decrypted.Slice(ProtoTagPos, 4);
        uint protoInt;
        byte[] tagCopy;
        if (protoTag.SequenceEqual(ProtoTagAbridged))
        {
            protoInt = ProtoAbridged;
            tagCopy = ProtoTagAbridged;
        }
        else if (protoTag.SequenceEqual(ProtoTagIntermediate))
        {
            protoInt = ProtoIntermediate;
            tagCopy = ProtoTagIntermediate;
        }
        else if (protoTag.SequenceEqual(ProtoTagSecure))
        {
            protoInt = ProtoPaddedIntermediate;
            tagCopy = ProtoTagSecure;
        }
        else
        {
            return null;
        }

        short dcIdx = BinaryPrimitives.ReadInt16LittleEndian(decrypted.Slice(DcIdxPos, 2));
        int absDc = Math.Abs((int)dcIdx);
        bool isMedia = dcIdx < 0;
        bool isTestDc = forceTestDc || absDc >= 10000;
        if (absDc >= 10000)
            absDc -= 10000;

        if (absDc <= 0)
            return null;

        return new ParsedClientHandshake(absDc, isMedia, isTestDc, protoInt, tagCopy, prekeyAndIv.ToArray());
    }

    /// <summary>Генерирует валидный 64-байтный MTProto obfuscated2 init-пакет для upstream Telegram.</summary>
    public static byte[] GenerateRelayInit(ReadOnlySpan<byte> protoTag, short dcIdx)
    {
        if (protoTag.Length != 4)
            throw new ArgumentException("ProtoTag must be 4 bytes.", nameof(protoTag));

        var rnd = new byte[HandshakeLength];
        while (true)
        {
            RandomNumberGenerator.Fill(rnd);
            if (!IsReservedInitPrefix(rnd))
                break;
        }

        var encKey = rnd.AsSpan(SkipLength, PrekeyLength);
        var encIv = rnd.AsSpan(SkipLength + PrekeyLength, IvLength);

        Span<byte> tailPlain = stackalloc byte[8];
        protoTag.CopyTo(tailPlain);
        BinaryPrimitives.WriteInt16LittleEndian(tailPlain.Slice(4, 2), dcIdx);
        RandomNumberGenerator.Fill(tailPlain.Slice(6, 2));

        Span<byte> encryptedFull = stackalloc byte[HandshakeLength];
        using (var encryptor = new AesCtrStream(encKey, encIv))
            encryptor.Transform(rnd, encryptedFull);

        for (int i = 0; i < 8; i++)
        {
            byte keystreamByte = (byte)(encryptedFull[ProtoTagPos + i] ^ rnd[ProtoTagPos + i]);
            rnd[ProtoTagPos + i] = (byte)(tailPlain[i] ^ keystreamByte);
        }

        return rnd;
    }

    /// <summary>Собирает 4 потоковых AES-256-CTR шифра для двустороннего моста клиент ↔ Telegram.</summary>
    public static MtProtoCryptoContext BuildCryptoContext(
        ReadOnlySpan<byte> clientDecPrekeyAndIv,
        ReadOnlySpan<byte> secret,
        ReadOnlySpan<byte> relayInit)
    {
        // Client -> Proxy decryptor (fast-forwarded past 64-byte init)
        var cltDecPrekey = clientDecPrekeyAndIv[..PrekeyLength];
        var cltDecIv = clientDecPrekeyAndIv[PrekeyLength..];
        var cltDecKey = DeriveSecretKey(cltDecPrekey, secret);

        // Proxy -> Client encryptor (reversed 48-byte key+iv, starts at counter 0)
        Span<byte> cltEncReversed = stackalloc byte[PrekeyLength + IvLength];
        for (int i = 0; i < cltEncReversed.Length; i++)
            cltEncReversed[i] = clientDecPrekeyAndIv[cltEncReversed.Length - 1 - i];

        var cltEncKey = DeriveSecretKey(cltEncReversed[..PrekeyLength], secret);
        var cltEncIv = cltEncReversed[PrekeyLength..];

        var cltDecryptor = new AesCtrStream(cltDecKey, cltDecIv);
        cltDecryptor.Skip(HandshakeLength);
        var cltEncryptor = new AesCtrStream(cltEncKey, cltEncIv);

        // Proxy -> Telegram encryptor (raw key without secret hash, fast-forwarded past 64-byte init)
        var relayPrekeyAndIv = relayInit.Slice(SkipLength, PrekeyLength + IvLength);
        var relayEncKey = relayPrekeyAndIv[..PrekeyLength];
        var relayEncIv = relayPrekeyAndIv[PrekeyLength..];

        // Telegram -> Proxy decryptor (reversed 48-byte raw key+iv, starts at counter 0)
        Span<byte> relayDecReversed = stackalloc byte[PrekeyLength + IvLength];
        for (int i = 0; i < relayDecReversed.Length; i++)
            relayDecReversed[i] = relayPrekeyAndIv[relayDecReversed.Length - 1 - i];

        var tgEncryptor = new AesCtrStream(relayEncKey, relayEncIv);
        tgEncryptor.Skip(HandshakeLength);
        var tgDecryptor = new AesCtrStream(relayDecReversed[..PrekeyLength], relayDecReversed[PrekeyLength..]);

        return new MtProtoCryptoContext(cltDecryptor, cltEncryptor, tgEncryptor, tgDecryptor);
    }

    public static Dictionary<int, string> ParseDcRedirects(string? text)
    {
        var result = new Dictionary<int, string>();
        if (string.IsNullOrWhiteSpace(text))
            return result;

        var tokens = text.Split(['\r', '\n', ',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var token in tokens)
        {
            int idx = token.IndexOf(':');
            if (idx <= 0 || idx >= token.Length - 1)
                continue;

            if (!int.TryParse(token[..idx], out int dc) || dc <= 0)
                continue;

            var ipStr = token[(idx + 1)..];
            if (IPAddress.TryParse(ipStr, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                result[dc] = ip.ToString();
        }

        return result;
    }

    public static string FormatDcRedirects(IReadOnlyDictionary<int, string> redirects) =>
        string.Join(", ", redirects.OrderBy(kv => kv.Key).Select(kv => $"{kv.Key}:{kv.Value}"));

    public static List<string> ParseDomainList(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return [];

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        foreach (var token in raw.Split(['\r', '\n', ',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var clean = token.Replace("https://", "", StringComparison.OrdinalIgnoreCase)
                             .Replace("http://", "", StringComparison.OrdinalIgnoreCase)
                             .Trim().TrimEnd('/').ToLowerInvariant();
            int slash = clean.IndexOf('/');
            if (slash > 0)
                clean = clean[..slash];

            if (IsValidDomain(clean) && seen.Add(clean))
                list.Add(clean);
        }

        return list;
    }

    public static bool IsValidDomain(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain) || domain.Length > 253)
            return false;
        if (domain.StartsWith('.') || domain.EndsWith('.'))
            return false;

        var labels = domain.Split('.');
        if (labels.Length < 2)
            return false;

        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-')
                return false;
            foreach (char c in label)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c != '-')
                    return false;
            }
        }

        var tld = labels[^1];
        return tld.Length >= 2 && tld.Any(char.IsAsciiLetter);
    }

    private static byte[] DeriveSecretKey(ReadOnlySpan<byte> prekey, ReadOnlySpan<byte> secret)
    {
        Span<byte> input = stackalloc byte[prekey.Length + secret.Length];
        prekey.CopyTo(input);
        secret.CopyTo(input[prekey.Length..]);
        return SHA256.HashData(input);
    }

    private static bool IsReservedInitPrefix(ReadOnlySpan<byte> rnd)
    {
        if (rnd[0] == 0xEF)
            return true;

        if (rnd[4] == 0 && rnd[5] == 0 && rnd[6] == 0 && rnd[7] == 0)
            return true;

        uint first4 = BinaryPrimitives.ReadUInt32BigEndian(rnd[..4]);
        return first4 is
            0x48454144 or // "HEAD"
            0x504F5354 or // "POST"
            0x47455420 or // "GET "
            0x4F505449 or // "OPTI"
            0xEEEEEEEE or
            0xDDDDDDDD or
            0x16030102;   // TLS ClientHello
    }
}

/// <summary>
/// Нарезает поток MTProto-данных на отдельные транспортные пакеты, чтобы каждый пакет
/// отправлялся отдельным бинарным WebSocket-фреймом (как требует Telegram /apiws).
/// </summary>
public sealed class MtProtoMsgSplitter
{
    private readonly uint _protoInt;
    private readonly List<byte> _cipherBuf = new(4096);
    private readonly List<byte> _plainBuf = new(4096);
    private bool _disabled;

    public MtProtoMsgSplitter(uint protoInt)
    {
        _protoInt = protoInt;
    }

    public List<byte[]> Split(ReadOnlySpan<byte> cipherChunk, ReadOnlySpan<byte> plainChunk)
    {
        var parts = new List<byte[]>();
        if (cipherChunk.IsEmpty)
            return parts;

        if (_disabled)
        {
            parts.Add(cipherChunk.ToArray());
            return parts;
        }

        _cipherBuf.AddRange(cipherChunk);
        _plainBuf.AddRange(plainChunk);

        int offset = 0;
        int total = _cipherBuf.Count;
        while (offset < total)
        {
            int? packetLen = NextPacketLength(offset, total - offset);
            if (packetLen is null)
                break;

            if (packetLen.Value <= 0)
            {
                parts.Add(_cipherBuf.GetRange(offset, total - offset).ToArray());
                offset = total;
                _disabled = true;
                break;
            }

            parts.Add(_cipherBuf.GetRange(offset, packetLen.Value).ToArray());
            offset += packetLen.Value;
        }

        if (offset > 0)
        {
            _cipherBuf.RemoveRange(0, offset);
            _plainBuf.RemoveRange(0, offset);
        }

        return parts;
    }

    public byte[]? Flush()
    {
        if (_cipherBuf.Count == 0)
            return null;

        var tail = _cipherBuf.ToArray();
        _cipherBuf.Clear();
        _plainBuf.Clear();
        return tail;
    }

    private int? NextPacketLength(int offset, int avail)
    {
        if (avail <= 0)
            return null;

        if (_protoInt == MtProtoProtocol.ProtoAbridged)
            return NextAbridgedLength(offset, avail);

        if (_protoInt is MtProtoProtocol.ProtoIntermediate or MtProtoProtocol.ProtoPaddedIntermediate)
            return NextIntermediateLength(offset, avail);

        return 0;
    }

    private int? NextAbridgedLength(int offset, int avail)
    {
        byte first = _plainBuf[offset];
        int headerLen;
        int payloadLen;

        if (first is 0x7F or 0xFF)
        {
            if (avail < 4)
                return null;

            int words = _plainBuf[offset + 1]
                | (_plainBuf[offset + 2] << 8)
                | (_plainBuf[offset + 3] << 16);
            payloadLen = words * 4;
            headerLen = 4;
        }
        else
        {
            payloadLen = (first & 0x7F) * 4;
            headerLen = 1;
        }

        if (payloadLen <= 0)
            return 0;

        int packetLen = headerLen + payloadLen;
        return avail < packetLen ? null : packetLen;
    }

    private int? NextIntermediateLength(int offset, int avail)
    {
        if (avail < 4)
            return null;

        uint raw = (uint)(_plainBuf[offset]
            | (_plainBuf[offset + 1] << 8)
            | (_plainBuf[offset + 2] << 16)
            | (_plainBuf[offset + 3] << 24));
        int payloadLen = (int)(raw & 0x7FFFFFFF);
        if (payloadLen <= 0)
            return 0;

        int packetLen = 4 + payloadLen;
        return avail < packetLen ? null : packetLen;
    }
}
