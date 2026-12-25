using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Nebula.Core.PacketEngine;

/// <summary>
/// Динамический генератор валидных Fake TLS 1.3 ClientHello, Fake QUIC Initial (v1 / v2),
/// STUN и игровых UDP-приманок прямо в памяти на C# — без 27 статических .bin файлов.
/// </summary>
public static class SyntheticPackets
{
    public static readonly IReadOnlyDictionary<string, string> BuiltInWhiteSniMap =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["default"] = "www.sferum.ru",
            ["tls_sferum"] = "www.sferum.ru",
            ["tls_google"] = "www.google.com",
            ["tls_google2"] = "www.google.com",
            ["tls_google3"] = "www.google.com",
            ["tls_4pda"] = "4pda.to",
            ["tls_onetrust"] = "max.ru",
            ["tls_5ka"] = "5ka.ru",
            ["tls_yandex"] = "yandex.ru",
            ["tls_vk"] = "vk.com",
            ["tls_ozon"] = "ozon.ru",
            ["tls_rutube"] = "rutube.ru",
            ["tls_mail"] = "mail.ru",
            ["tls_awswaf"] = "awswaf.com",
            ["tls_steamstatic"] = "steamstatic.com",
            ["tls_steam_chat"] = "steam-chat.com",
            ["tls_teamspeak"] = "teamspeak.com",
            ["tls_sochi_park"] = "sochipark.ru"
        };

    public static string ResolveWhiteSni(string blobIdOrDomain)
    {
        if (string.IsNullOrWhiteSpace(blobIdOrDomain))
            return "www.sferum.ru";
        if (BuiltInWhiteSniMap.TryGetValue(blobIdOrDomain.Trim(), out var mapped))
            return mapped;
        return blobIdOrDomain.Contains('.') ? blobIdOrDomain.Trim() : "www.sferum.ru";
    }

    /// <summary>
    /// Генерирует 100% RFC-валидный TLS 1.3 ClientHello (Chrome-подобный отпечаток с GREASE,
    /// случайным Random/SessionID/X25519 KeyShare и указанным белым SNI).
    /// </summary>
    public static byte[] BuildFakeTlsClientHello(string sniDomain, int minTotalLength = 517)
    {
        var sni = string.IsNullOrWhiteSpace(sniDomain) ? "www.sferum.ru" : sniDomain.Trim().ToLowerInvariant();
        var sniBytes = Encoding.ASCII.GetBytes(sni);

        using var extMs = new MemoryStream(512);

        // 1. GREASE extension
        WriteExt(extMs, 0x2A2A, []);

        // 2. server_name (0x0000)
        {
            var sniExt = new byte[2 + 1 + 2 + sniBytes.Length];
            BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(0, 2), (ushort)(3 + sniBytes.Length));
            sniExt[2] = 0x00; // host_name
            BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(3, 2), (ushort)sniBytes.Length);
            sniBytes.CopyTo(sniExt.AsSpan(5));
            WriteExt(extMs, 0x0000, sniExt);
        }

        // 3. extended_master_secret (0x0017) & renegotiation_info (0xFF01)
        WriteExt(extMs, 0x0017, []);
        WriteExt(extMs, 0xFF01, [0x00]);

        // 4. supported_groups (0x000A): GREASE, X25519, secp256r1, secp384r1
        WriteExt(extMs, 0x000A, [0x00, 0x08, 0x1A, 0x1A, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18]);

        // 5. ec_point_formats (0x000B)
        WriteExt(extMs, 0x000B, [0x01, 0x00]);

        // 6. ALPN (0x0010): h2, http/1.1
        WriteExt(extMs, 0x0010, [0x00, 0x0C, 0x02, (byte)'h', (byte)'2', 0x08, (byte)'h', (byte)'t', (byte)'t', (byte)'p', (byte)'/', (byte)'1', (byte)'.', (byte)'1']);

        // 7. signature_algorithms (0x000D)
        WriteExt(extMs, 0x000D, [0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01]);

        // 8. supported_versions (0x002B): GREASE, TLS 1.3, TLS 1.2
        WriteExt(extMs, 0x002B, [0x06, 0x3A, 0x3A, 0x03, 0x04, 0x03, 0x03]);

        // 9. psk_key_exchange_modes (0x002D)
        WriteExt(extMs, 0x002D, [0x01, 0x01]);

        // 10. key_share (0x0033): X25519 (32 random bytes)
        {
            var ks = new byte[2 + 2 + 2 + 32];
            BinaryPrimitives.WriteUInt16BigEndian(ks.AsSpan(0, 2), 36);
            BinaryPrimitives.WriteUInt16BigEndian(ks.AsSpan(2, 2), 0x001D);
            BinaryPrimitives.WriteUInt16BigEndian(ks.AsSpan(4, 2), 32);
            RandomNumberGenerator.Fill(ks.AsSpan(6, 32));
            WriteExt(extMs, 0x0033, ks);
        }

        // Cipher suites (Chrome-like)
        ReadOnlySpan<byte> cipherSuites =
        [
            0x4A, 0x4A, // GREASE
            0x13, 0x01, // TLS_AES_128_GCM_SHA256
            0x13, 0x02, // TLS_AES_256_GCM_SHA384
            0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
            0xC0, 0x2B, // ECDHE_ECDSA_AES_128_GCM
            0xC0, 0x2F, // ECDHE_RSA_AES_128_GCM
            0xCC, 0xA9, // ECDHE_ECDSA_CHACHA20
            0xCC, 0xA8, // ECDHE_RSA_CHACHA20
            0xC0, 0x2C,
            0xC0, 0x30
        ];

        // 11. Padding extension (0x0015) до нужного реалистичного размера (например, 517..680 байт)
        int baseLenWithoutPadding = 5 + 4 + 2 + 32 + 1 + 32 + 2 + cipherSuites.Length + 2 + 2 + (int)extMs.Length;
        if (minTotalLength > baseLenWithoutPadding + 4)
        {
            int padLen = minTotalLength - baseLenWithoutPadding - 4;
            WriteExt(extMs, 0x0015, new byte[padLen]);
        }

        var extBytes = extMs.ToArray();

        // Сборка Handshake body
        using var bodyMs = new MemoryStream(extBytes.Length + 128);
        bodyMs.WriteByte(0x03); bodyMs.WriteByte(0x03); // Legacy version TLS 1.2
        Span<byte> random32 = stackalloc byte[32];
        RandomNumberGenerator.Fill(random32);
        bodyMs.Write(random32);

        bodyMs.WriteByte(32); // SessionID length
        RandomNumberGenerator.Fill(random32);
        bodyMs.Write(random32);

        Span<byte> u16 = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(u16, (ushort)cipherSuites.Length);
        bodyMs.Write(u16);
        bodyMs.Write(cipherSuites);

        bodyMs.WriteByte(1); // Compression methods length
        bodyMs.WriteByte(0); // null compression

        BinaryPrimitives.WriteUInt16BigEndian(u16, (ushort)extBytes.Length);
        bodyMs.Write(u16);
        bodyMs.Write(extBytes);

        var body = bodyMs.ToArray();
        int handshakeLen = 4 + body.Length;
        var record = new byte[5 + handshakeLen];
        record[0] = 0x16; // Handshake
        record[1] = 0x03;
        record[2] = 0x01; // Record layer TLS 1.0
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3, 2), (ushort)handshakeLen);

        record[5] = 0x01; // ClientHello
        record[6] = (byte)((body.Length >> 16) & 0xFF);
        record[7] = (byte)((body.Length >> 8) & 0xFF);
        record[8] = (byte)(body.Length & 0xFF);
        body.CopyTo(record.AsSpan(9));

        return record;
    }

    /// <summary>Генерирует реалистичный 1250-байтный Fake QUIC Initial пакет (RFC 9000 v1 или RFC 9369 v2).</summary>
    public static byte[] BuildFakeQuicInitial(bool quicV2 = false, int totalSize = 1250)
    {
        var pkt = new byte[Math.Clamp(totalSize, 1200, 1380)];
        RandomNumberGenerator.Fill(pkt);

        pkt[0] = quicV2 ? (byte)0xD3 : (byte)0xC3; // Long header + Initial + 4-byte PN
        uint version = quicV2 ? 0x6B3343CFu : 0x00000001u;
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(1, 4), version);

        pkt[5] = 8; // DCID len = 8
        pkt[14] = 8; // SCID len = 8
        pkt[23] = 0; // Token len = 0

        int rem = pkt.Length - 26;
        // 2-byte QUIC varint length (prefix 01)
        pkt[24] = (byte)(0x40 | ((rem >> 8) & 0x3F));
        pkt[25] = (byte)(rem & 0xFF);
        return pkt;
    }

    /// <summary>Генерирует валидный STUN Binding Request (для обмана DPI на TCP/UDP).</summary>
    public static byte[] BuildFakeStunBindingRequest()
    {
        var pkt = new byte[20];
        pkt[0] = 0x00; pkt[1] = 0x01; // Binding Request
        pkt[2] = 0x00; pkt[3] = 0x00; // Length = 0
        pkt[4] = 0x21; pkt[5] = 0x12; pkt[6] = 0xA4; pkt[7] = 0x42; // Magic Cookie
        RandomNumberGenerator.Fill(pkt.AsSpan(8, 12)); // Transaction ID
        return pkt;
    }

    /// <summary>Генерирует 1200-байтную игровую UDP-приманку (для GameFilter UDP и Discord Voice).</summary>
    public static byte[] BuildFakeGameUdpDecoy(int size = 1200)
    {
        var pkt = new byte[Math.Clamp(size, 64, 1350)];
        RandomNumberGenerator.Fill(pkt);
        return pkt;
    }

    private static void WriteExt(MemoryStream ms, ushort type, ReadOnlySpan<byte> data)
    {
        Span<byte> hdr = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(hdr[..2], type);
        BinaryPrimitives.WriteUInt16BigEndian(hdr.Slice(2, 2), (ushort)data.Length);
        ms.Write(hdr);
        if (!data.IsEmpty)
            ms.Write(data);
    }
}
