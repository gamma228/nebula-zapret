using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Nebula.Core.PacketEngine;

public enum L4Protocol : byte
{
    Unknown = 0,
    Tcp = 6,
    Udp = 17
}

public enum L7PayloadKind : byte
{
    Unknown = 0,
    TlsClientHello,
    HttpRequest,
    HttpResponse,
    QuicInitial,
    Stun,
    DiscordDiscovery,
    Dtls,
    RtpOrRtcp
}

[Flags]
public enum TcpFlags : byte
{
    None = 0,
    Fin = 0x01,
    Syn = 0x02,
    Rst = 0x04,
    Psh = 0x08,
    Ack = 0x10,
    Urg = 0x20
}

/// <summary>Разобранные метаданные сетевого IPv4/IPv6 + TCP/UDP пакета без лишних аллокаций.</summary>
public readonly struct ParsedIpPacket
{
    public bool IsValid { get; init; }
    public bool IsIPv6 { get; init; }
    public int IpHeaderLength { get; init; }
    public int TotalLength { get; init; }
    public byte Ttl { get; init; }
    public L4Protocol Protocol { get; init; }
    public uint SrcIpv4 { get; init; }
    public uint DstIpv4 { get; init; }

    public int L4Offset { get; init; }
    public int L4HeaderLength { get; init; }
    public ushort SrcPort { get; init; }
    public ushort DstPort { get; init; }
    public uint TcpSeq { get; init; }
    public uint TcpAck { get; init; }
    public TcpFlags TcpFlags { get; init; }
    public ushort TcpWindow { get; init; }
    /// <summary>Смещение 4-байтного поля TSval внутри TCP-опций (0 если опции Timestamp нет).</summary>
    public int TcpTimestampValOffset { get; init; }

    public int PayloadOffset { get; init; }
    public int PayloadLength { get; init; }
}

/// <summary>Результат L7-анализа пакета (TLS SNI, HTTP Host, QUIC Initial, STUN, Discord).</summary>
public readonly record struct L7InspectResult(
    L7PayloadKind Kind,
    string? Hostname,
    int HostOffsetInPayload,
    int HostLength,
    int HttpStatusCode = 0,
    string? HttpLocation = null);

/// <summary>
/// Сверхбыстрый парсер IPv4/IPv6, TCP/UDP, TLS ClientHello SNI, HTTP Host/Redirect,
/// QUIC Initial (с нативной дешифровкой RFC 9001 HKDF + AES-128-GCM для извлечения SNI!),
/// STUN, Discord Discovery и RFC 1071 контрольных сумм.
/// </summary>
public static class PacketParser
{
    private static readonly byte[] QuicV1Salt = Convert.FromHexString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
    private static readonly byte[] QuicV2Salt = Convert.FromHexString("0dede3def700a6db819381be6e269dcbf9bd2ed9");

    public static ParsedIpPacket Parse(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 20)
            return default;

        int version = packet[0] >> 4;
        if (version == 4)
            return ParseIpv4(packet);
        if (version == 6)
            return ParseIpv6(packet);

        return default;
    }

    private static ParsedIpPacket ParseIpv4(ReadOnlySpan<byte> packet)
    {
        int ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > packet.Length)
            return default;

        int totalLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
        if (totalLen < ihl || totalLen > packet.Length)
            totalLen = packet.Length;

        byte ttl = packet[8];
        var proto = (L4Protocol)packet[9];
        uint srcIp = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(12, 4));
        uint dstIp = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(16, 4));

        return ParseL4(packet, isIpv6: false, ihl, totalLen, ttl, proto, srcIp, dstIp);
    }

    private static ParsedIpPacket ParseIpv6(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 40)
            return default;

        int payloadLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
        int totalLen = Math.Min(packet.Length, 40 + payloadLen);
        byte nextHeader = packet[6];
        byte hopLimit = packet[7];

        int offset = 40;
        // Пропускаем стандартные IPv6 extension headers, если встречаются
        for (int guard = 0; guard < 6; guard++)
        {
            if (nextHeader is 0 or 43 or 60) // Hop-by-Hop, Routing, Destination Options
            {
                if (offset + 2 > totalLen)
                    return default;
                nextHeader = packet[offset];
                int extLen = (packet[offset + 1] + 1) * 8;
                offset += extLen;
                if (offset > totalLen)
                    return default;
            }
            else
            {
                break;
            }
        }

        // Для трекинга IPv6 потоков используем стабильный 32-битный XOR-хэш адресов
        uint srcHash = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(8, 4))
            ^ BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(12, 4))
            ^ BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(16, 4))
            ^ BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(20, 4));
        uint dstHash = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(24, 4))
            ^ BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(28, 4))
            ^ BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(32, 4))
            ^ BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(36, 4));

        return ParseL4(packet, isIpv6: true, offset, totalLen, hopLimit, (L4Protocol)nextHeader, srcHash, dstHash);
    }

    private static ParsedIpPacket ParseL4(
        ReadOnlySpan<byte> packet,
        bool isIpv6,
        int l4Offset,
        int totalLen,
        byte ttl,
        L4Protocol proto,
        uint srcIp,
        uint dstIp)
    {
        if (proto == L4Protocol.Tcp)
        {
            if (l4Offset + 20 > totalLen)
                return default;

            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(l4Offset, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(l4Offset + 2, 2));
            uint seq = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(l4Offset + 4, 4));
            uint ack = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(l4Offset + 8, 4));
            int tcpHdrLen = ((packet[l4Offset + 12] >> 4) & 0x0F) * 4;
            if (tcpHdrLen < 20 || l4Offset + tcpHdrLen > totalLen)
                return default;

            var flags = (TcpFlags)(packet[l4Offset + 13] & 0x3F);
            ushort window = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(l4Offset + 14, 2));
            int tsOffset = FindTcpTimestampOptionOffset(packet, l4Offset + 20, l4Offset + tcpHdrLen);

            int payloadOff = l4Offset + tcpHdrLen;
            int payloadLen = totalLen - payloadOff;

            return new ParsedIpPacket
            {
                IsValid = true,
                IsIPv6 = isIpv6,
                IpHeaderLength = l4Offset,
                TotalLength = totalLen,
                Ttl = ttl,
                Protocol = L4Protocol.Tcp,
                SrcIpv4 = srcIp,
                DstIpv4 = dstIp,
                L4Offset = l4Offset,
                L4HeaderLength = tcpHdrLen,
                SrcPort = srcPort,
                DstPort = dstPort,
                TcpSeq = seq,
                TcpAck = ack,
                TcpFlags = flags,
                TcpWindow = window,
                TcpTimestampValOffset = tsOffset,
                PayloadOffset = payloadOff,
                PayloadLength = payloadLen
            };
        }

        if (proto == L4Protocol.Udp)
        {
            if (l4Offset + 8 > totalLen)
                return default;

            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(l4Offset, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(l4Offset + 2, 2));
            int payloadOff = l4Offset + 8;
            int payloadLen = totalLen - payloadOff;

            return new ParsedIpPacket
            {
                IsValid = true,
                IsIPv6 = isIpv6,
                IpHeaderLength = l4Offset,
                TotalLength = totalLen,
                Ttl = ttl,
                Protocol = L4Protocol.Udp,
                SrcIpv4 = srcIp,
                DstIpv4 = dstIp,
                L4Offset = l4Offset,
                L4HeaderLength = 8,
                SrcPort = srcPort,
                DstPort = dstPort,
                PayloadOffset = payloadOff,
                PayloadLength = payloadLen
            };
        }

        return default;
    }

    private static int FindTcpTimestampOptionOffset(ReadOnlySpan<byte> packet, int optStart, int optEnd)
    {
        int pos = optStart;
        while (pos < optEnd)
        {
            byte kind = packet[pos];
            if (kind == 0) // End of Options
                break;
            if (kind == 1) // NOP
            {
                pos++;
                continue;
            }

            if (pos + 1 >= optEnd)
                break;
            byte len = packet[pos + 1];
            if (len < 2 || pos + len > optEnd)
                break;

            if (kind == 8 && len == 10) // TCP Timestamp Option (Kind=8, Len=10, TSval at +2, TSecr at +6)
                return pos + 2;

            pos += len;
        }

        return 0;
    }

    /// <summary>Определяет L7-протокол (TLS ClientHello, HTTP, QUIC Initial, STUN, Discord) и извлекает SNI/Host.</summary>
    public static L7InspectResult InspectL7(L4Protocol proto, ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 4)
            return new L7InspectResult(L7PayloadKind.Unknown, null, -1, 0);

        if (proto == L4Protocol.Tcp)
        {
            // TLS Record: ContentType=0x16 (Handshake), Version=0x03 0x00..0x04, HandshakeType=0x01 (ClientHello)
            if (payload.Length >= 43 && payload[0] == 0x16 && payload[1] == 0x03 && payload[2] <= 0x04 && payload[5] == 0x01)
            {
                if (TryExtractTlsSni(payload, out var sni, out int hostOff, out int hostLen))
                    return new L7InspectResult(L7PayloadKind.TlsClientHello, sni, hostOff, hostLen);
                return new L7InspectResult(L7PayloadKind.TlsClientHello, null, -1, 0);
            }

            // HTTP Request
            if (LooksLikeHttpRequest(payload))
            {
                TryExtractHttpHost(payload, out var host, out int hostOff, out int hostLen);
                return new L7InspectResult(L7PayloadKind.HttpRequest, host, hostOff, hostLen);
            }

            // HTTP Response (для обнаружения DPI-редиректов 301/302/307)
            if (payload.Length >= 12 && payload[0] == 'H' && payload[1] == 'T' && payload[2] == 'T' && payload[3] == 'P' && payload[4] == '/')
            {
                ParseHttpResponse(payload, out int statusCode, out var location);
                return new L7InspectResult(L7PayloadKind.HttpResponse, null, -1, 0, statusCode, location);
            }
        }
        else if (proto == L4Protocol.Udp)
        {
            // QUIC Initial (Long Header: 0xC0..0xCF для v1, 0xD0..0xDF для v2)
            if (IsQuicInitial(payload, out bool isV2))
            {
                var sni = TryExtractQuicInitialSni(payload, isV2);
                return new L7InspectResult(L7PayloadKind.QuicInitial, sni, -1, 0);
            }

            // STUN Binding Request (type 0x0001, magic cookie 0x2112A442 at offset 4)
            if (payload.Length >= 20 && payload[0] == 0x00 && payload[1] == 0x01
                && payload[4] == 0x21 && payload[5] == 0x12 && payload[6] == 0xA4 && payload[7] == 0x42)
            {
                return new L7InspectResult(L7PayloadKind.Stun, null, -1, 0);
            }

            // Discord Voice IP Discovery (type 0x0001, length 70 bytes -> total 74 bytes)
            if (payload.Length == 74 && payload[0] == 0x00 && payload[1] == 0x01 && payload[2] == 0x00 && payload[3] == 70)
            {
                return new L7InspectResult(L7PayloadKind.DiscordDiscovery, null, -1, 0);
            }

            // DTLS (WebRTC / Discord Voice & Go Live SRTP key exchange: ContentType 20..23, version 0xFE 0xFF/0xFD)
            if (payload.Length >= 13 && payload[0] is >= 20 and <= 23 && payload[1] == 0xFE && payload[2] is 0xFF or 0xFD)
            {
                return new L7InspectResult(L7PayloadKind.Dtls, null, -1, 0);
            }

            // RTP / RTCP (WebRTC / Discord Screen Share media & PLI/NACK: version=2 -> top 2 bits 10)
            if (payload.Length >= 12 && (payload[0] & 0xC0) == 0x80
                && (payload[1] is >= 192 and <= 223 || (payload[1] & 0x7F) is >= 96 and <= 127))
            {
                return new L7InspectResult(L7PayloadKind.RtpOrRtcp, null, -1, 0);
            }
        }

        return new L7InspectResult(L7PayloadKind.Unknown, null, -1, 0);
    }

    public static bool TryExtractTlsSni(ReadOnlySpan<byte> tlsRecord, out string? sni, out int hostOffset, out int hostLength)
    {
        sni = null;
        hostOffset = -1;
        hostLength = 0;

        if (tlsRecord.Length < 43 || tlsRecord[0] != 0x16 || tlsRecord[5] != 0x01)
            return false;

        int pos = 5 + 4 + 2 + 32; // Record(5) + HandshakeHdr(4) + ClientVersion(2) + Random(32) = 43
        if (pos >= tlsRecord.Length)
            return false;

        int sidLen = tlsRecord[pos++];
        pos += sidLen;
        if (pos + 2 > tlsRecord.Length)
            return false;

        int csLen = BinaryPrimitives.ReadUInt16BigEndian(tlsRecord.Slice(pos, 2));
        pos += 2 + csLen;
        if (pos + 1 > tlsRecord.Length)
            return false;

        int compLen = tlsRecord[pos++];
        pos += compLen;
        if (pos + 2 > tlsRecord.Length)
            return false;

        int extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(tlsRecord.Slice(pos, 2));
        pos += 2;
        int extEnd = Math.Min(tlsRecord.Length, pos + extTotalLen);

        while (pos + 4 <= extEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(tlsRecord.Slice(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(tlsRecord.Slice(pos + 2, 2));
            pos += 4;
            if (pos + extLen > extEnd)
                break;

            if (extType == 0x0000 && extLen >= 5) // server_name
            {
                int listLen = BinaryPrimitives.ReadUInt16BigEndian(tlsRecord.Slice(pos, 2));
                int listEnd = Math.Min(pos + 2 + listLen, pos + extLen);
                int p = pos + 2;
                while (p + 3 <= listEnd)
                {
                    byte nameType = tlsRecord[p];
                    ushort nameLen = BinaryPrimitives.ReadUInt16BigEndian(tlsRecord.Slice(p + 1, 2));
                    p += 3;
                    if (p + nameLen > listEnd)
                        break;

                    if (nameType == 0x00 && nameLen > 0)
                    {
                        hostOffset = p;
                        hostLength = nameLen;
                        sni = Encoding.ASCII.GetString(tlsRecord.Slice(p, nameLen)).ToLowerInvariant();
                        return true;
                    }

                    p += nameLen;
                }
            }

            pos += extLen;
        }

        return false;
    }

    /// <summary>Извлекает SNI прямо из Handshake-фрейма ClientHello (без 5-байтного TLS Record заголовка — для QUIC CRYPTO).</summary>
    public static bool TryExtractTlsHandshakeSni(ReadOnlySpan<byte> handshake, out string? sni)
    {
        sni = null;
        if (handshake.Length < 40 || handshake[0] != 0x01)
            return false;

        // Препендим фиктивный 5-байтный TLS Record заголовок для переиспользования парсера
        var buf = new byte[5 + handshake.Length];
        buf[0] = 0x16;
        buf[1] = 0x03;
        buf[2] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(3, 2), (ushort)Math.Min(handshake.Length, ushort.MaxValue));
        handshake.CopyTo(buf.AsSpan(5));
        return TryExtractTlsSni(buf, out sni, out _, out _);
    }

    public static bool IsQuicInitial(ReadOnlySpan<byte> udpPayload, out bool isV2)
    {
        isV2 = false;
        if (udpPayload.Length < 100)
            return false;

        byte first = udpPayload[0];
        if ((first & 0xC0) != 0xC0) // Long Header + Fixed Bit
            return false;

        uint ver = BinaryPrimitives.ReadUInt32BigEndian(udpPayload.Slice(1, 4));
        int pktType = (first >> 4) & 0x03;

        if (ver == 0x00000001 && pktType == 0) // QUIC v1 Initial
            return true;

        if (ver == 0x6B3343CF && pktType == 1) // QUIC v2 Initial (RFC 9369)
        {
            isV2 = true;
            return true;
        }

        return false;
    }

    /// <summary>
    /// Дешифрует QUIC Initial пакет по RFC 9001 (HKDF-SHA256 + AES-128-GCM + Header Protection)
    /// и вытаскивает реальный TLS SNI домен прямо из UDP:443 пакета!
    /// </summary>
    public static string? TryExtractQuicInitialSni(ReadOnlySpan<byte> pkt, bool isV2)
    {
        try
        {
            if (pkt.Length < 64)
                return null;

            int pos = 5;
            int dcidLen = pkt[pos++];
            if (dcidLen == 0 || dcidLen > 20 || pos + dcidLen >= pkt.Length)
                return null;
            var dcid = pkt.Slice(pos, dcidLen);
            pos += dcidLen;

            int scidLen = pkt[pos++];
            if (scidLen > 20 || pos + scidLen >= pkt.Length)
                return null;
            pos += scidLen;

            if (!TryReadQuicVarInt(pkt, ref pos, out ulong tokenLen) || pos + (long)tokenLen >= pkt.Length)
                return null;
            pos += (int)tokenLen;

            if (!TryReadQuicVarInt(pkt, ref pos, out ulong remainingLen) || remainingLen < 20)
                return null;

            int pnOffset = pos;
            if (pnOffset + 4 + 16 > pkt.Length)
                return null;

            // RFC 9001 Initial Key Derivation
            var salt = isV2 ? QuicV2Salt : QuicV1Salt;
            Span<byte> initialSecret = stackalloc byte[32];
            HKDF.Extract(HashAlgorithmName.SHA256, dcid, salt, initialSecret);

            Span<byte> clientInitialSecret = stackalloc byte[32];
            HkdfExpandLabel(initialSecret, "client in", clientInitialSecret);

            Span<byte> key = stackalloc byte[16];
            Span<byte> iv = stackalloc byte[12];
            Span<byte> hp = stackalloc byte[16];
            HkdfExpandLabel(clientInitialSecret, isV2 ? "quicv2 key" : "quic key", key);
            HkdfExpandLabel(clientInitialSecret, isV2 ? "quicv2 iv" : "quic iv", iv);
            HkdfExpandLabel(clientInitialSecret, isV2 ? "quicv2 hp" : "quic hp", hp);

            // Header Protection (AES-128-ECB)
            var sample = pkt.Slice(pnOffset + 4, 16);
            Span<byte> mask = stackalloc byte[16];
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key.Length == 16 ? hp.ToArray() : hp.ToArray();
                using var enc = aes.CreateEncryptor();
                var sampleArr = sample.ToArray();
                var maskArr = new byte[16];
                enc.TransformBlock(sampleArr, 0, 16, maskArr, 0);
                maskArr.CopyTo(mask);
            }

            byte unprotectedFirst = (byte)(pkt[0] ^ (mask[0] & 0x0F));
            int pnLen = (unprotectedFirst & 0x03) + 1;
            if (pnOffset + pnLen + 16 > pkt.Length)
                return null;

            // Reconstruct AAD (header up to end of unprotected packet number)
            int aadLen = pnOffset + pnLen;
            var aad = pkt[..aadLen].ToArray();
            aad[0] = unprotectedFirst;
            uint pn = 0;
            for (int i = 0; i < pnLen; i++)
            {
                byte b = (byte)(pkt[pnOffset + i] ^ mask[1 + i]);
                aad[pnOffset + i] = b;
                pn = (pn << 8) | b;
            }

            int cipherLen = (int)Math.Min((long)remainingLen - pnLen, pkt.Length - aadLen);
            if (cipherLen <= 16)
                return null;

            // Nonce = IV XOR packetNumber
            Span<byte> nonce = stackalloc byte[12];
            iv.CopyTo(nonce);
            for (int i = 0; i < 4; i++)
                nonce[11 - i] ^= (byte)((pn >> (i * 8)) & 0xFF);

            int ptLen = cipherLen - 16;
            var ciphertext = pkt.Slice(aadLen, ptLen);
            var tag = pkt.Slice(aadLen + ptLen, 16);
            var plaintext = new byte[ptLen];

            using (var gcm = new AesGcm(key, 16))
                gcm.Decrypt(nonce, ciphertext, tag, plaintext, aad);

            // Parse QUIC frames to locate CRYPTO frame (type 0x06)
            int fp = 0;
            while (fp < plaintext.Length)
            {
                byte frameType = plaintext[fp++];
                if (frameType == 0x00) // PADDING
                    continue;
                if (frameType == 0x01) // PING
                    continue;
                if (frameType == 0x06) // CRYPTO
                {
                    if (!TryReadQuicVarInt(plaintext, ref fp, out _)) // offset
                        break;
                    if (!TryReadQuicVarInt(plaintext, ref fp, out ulong dataLen))
                        break;
                    int len = (int)Math.Min((long)dataLen, plaintext.Length - fp);
                    if (len >= 40 && TryExtractTlsHandshakeSni(plaintext.AsSpan(fp, len), out var sni))
                        return sni;
                    fp += len;
                }
                else
                {
                    break;
                }
            }
        }
        catch
        {
            // Пакет может быть обрезан или нестандартный — не критично
        }

        return null;
    }

    private static void HkdfExpandLabel(ReadOnlySpan<byte> prk, string label, Span<byte> output)
    {
        var fullLabel = Encoding.ASCII.GetBytes("tls13 " + label);
        var info = new byte[2 + 1 + fullLabel.Length + 1];
        BinaryPrimitives.WriteUInt16BigEndian(info.AsSpan(0, 2), (ushort)output.Length);
        info[2] = (byte)fullLabel.Length;
        fullLabel.CopyTo(info.AsSpan(3));
        info[^1] = 0;
        HKDF.Expand(HashAlgorithmName.SHA256, prk, output, info);
    }

    private static bool TryReadQuicVarInt(ReadOnlySpan<byte> buf, ref int pos, out ulong value)
    {
        value = 0;
        if (pos >= buf.Length)
            return false;

        int prefix = buf[pos] >> 6;
        int len = 1 << prefix;
        if (pos + len > buf.Length)
            return false;

        value = (ulong)(buf[pos] & 0x3F);
        for (int i = 1; i < len; i++)
            value = (value << 8) | buf[pos + i];

        pos += len;
        return true;
    }

    private static bool LooksLikeHttpRequest(ReadOnlySpan<byte> p)
    {
        if (p.Length < 14)
            return false;
        return (p[0] == 'G' && p[1] == 'E' && p[2] == 'T' && p[3] == ' ')
            || (p[0] == 'P' && p[1] == 'O' && p[2] == 'S' && p[3] == 'T' && p[4] == ' ')
            || (p[0] == 'H' && p[1] == 'E' && p[2] == 'A' && p[3] == 'D' && p[4] == ' ')
            || (p[0] == 'P' && p[1] == 'U' && p[2] == 'T' && p[3] == ' ')
            || (p[0] == 'O' && p[1] == 'P' && p[2] == 'T' && p[3] == 'I');
    }

    private static bool TryExtractHttpHost(ReadOnlySpan<byte> payload, out string? host, out int hostOff, out int hostLen)
    {
        host = null;
        hostOff = -1;
        hostLen = 0;

        int limit = Math.Min(payload.Length, 1024);
        var text = Encoding.ASCII.GetString(payload[..limit]);
        int idx = text.IndexOf("\r\nHost:", StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
            return false;

        int valStart = idx + 7;
        while (valStart < text.Length && text[valStart] == ' ')
            valStart++;

        int valEnd = text.IndexOf("\r\n", valStart, StringComparison.Ordinal);
        if (valEnd < 0)
            valEnd = text.Length;

        var rawHost = text[valStart..valEnd].Trim();
        int colon = rawHost.IndexOf(':');
        if (colon > 0)
            rawHost = rawHost[..colon];

        if (rawHost.Length == 0)
            return false;

        host = rawHost.ToLowerInvariant();
        hostOff = valStart;
        hostLen = rawHost.Length;
        return true;
    }

    private static void ParseHttpResponse(ReadOnlySpan<byte> payload, out int statusCode, out string? location)
    {
        statusCode = 0;
        location = null;
        int limit = Math.Min(payload.Length, 512);
        var text = Encoding.ASCII.GetString(payload[..limit]);
        int sp1 = text.IndexOf(' ');
        if (sp1 > 0 && sp1 + 4 <= text.Length)
            int.TryParse(text.AsSpan(sp1 + 1, 3), out statusCode);

        int locIdx = text.IndexOf("\r\nLocation:", StringComparison.OrdinalIgnoreCase);
        if (locIdx >= 0)
        {
            int start = locIdx + 11;
            int end = text.IndexOf("\r\n", start, StringComparison.Ordinal);
            location = (end > start ? text[start..end] : text[start..]).Trim();
        }
    }

    /// <summary>Вычисляет и записывает RFC 1071 контрольные суммы IPv4 + TCP/UDP (для автономного расчёта и юнит-тестов).</summary>
    public static void ComputeChecksums(Span<byte> packet)
    {
        if (packet.Length < 20)
            return;

        int ver = packet[0] >> 4;
        if (ver == 4)
        {
            int ihl = (packet[0] & 0x0F) * 4;
            if (ihl < 20 || ihl > packet.Length)
                return;

            // IPv4 Header Checksum
            packet[10] = 0;
            packet[11] = 0;
            ushort ipSum = OnesComplementSum(packet[..ihl]);
            BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(10, 2), ipSum);

            byte proto = packet[9];
            int totalLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
            if (totalLen < ihl || totalLen > packet.Length)
                totalLen = packet.Length;

            int l4Len = totalLen - ihl;
            if (proto == 6 && l4Len >= 20) // TCP
            {
                packet[ihl + 16] = 0;
                packet[ihl + 17] = 0;
                ushort tcpSum = ComputeIpv4L4Checksum(packet.Slice(12, 4), packet.Slice(16, 4), 6, packet.Slice(ihl, l4Len));
                BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(ihl + 16, 2), tcpSum);
            }
            else if (proto == 17 && l4Len >= 8) // UDP
            {
                packet[ihl + 6] = 0;
                packet[ihl + 7] = 0;
                ushort udpSum = ComputeIpv4L4Checksum(packet.Slice(12, 4), packet.Slice(16, 4), 17, packet.Slice(ihl, l4Len));
                if (udpSum == 0) udpSum = 0xFFFF;
                BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(ihl + 6, 2), udpSum);
            }
        }
        else if (ver == 6 && packet.Length >= 40)
        {
            byte next = packet[6];
            int l4Len = packet.Length - 40;
            if (next == 6 && l4Len >= 20)
            {
                packet[56] = 0;
                packet[57] = 0;
                ushort tcpSum = ComputeIpv6L4Checksum(packet.Slice(8, 16), packet.Slice(24, 16), 6, packet.Slice(40, l4Len));
                BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(56, 2), tcpSum);
            }
            else if (next == 17 && l4Len >= 8)
            {
                packet[46] = 0;
                packet[47] = 0;
                ushort udpSum = ComputeIpv6L4Checksum(packet.Slice(8, 16), packet.Slice(24, 16), 17, packet.Slice(40, l4Len));
                if (udpSum == 0) udpSum = 0xFFFF;
                BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(46, 2), udpSum);
            }
        }
    }

    private static ushort ComputeIpv4L4Checksum(ReadOnlySpan<byte> src, ReadOnlySpan<byte> dst, byte proto, ReadOnlySpan<byte> l4)
    {
        uint sum = 0;
        sum += BinaryPrimitives.ReadUInt16BigEndian(src[..2]);
        sum += BinaryPrimitives.ReadUInt16BigEndian(src.Slice(2, 2));
        sum += BinaryPrimitives.ReadUInt16BigEndian(dst[..2]);
        sum += BinaryPrimitives.ReadUInt16BigEndian(dst.Slice(2, 2));
        sum += proto;
        sum += (uint)l4.Length;
        return FinalizeSum(AddBytesToSum(sum, l4));
    }

    private static ushort ComputeIpv6L4Checksum(ReadOnlySpan<byte> src, ReadOnlySpan<byte> dst, byte proto, ReadOnlySpan<byte> l4)
    {
        uint sum = 0;
        for (int i = 0; i < 16; i += 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(src.Slice(i, 2));
            sum += BinaryPrimitives.ReadUInt16BigEndian(dst.Slice(i, 2));
        }

        sum += (uint)l4.Length;
        sum += proto;
        return FinalizeSum(AddBytesToSum(sum, l4));
    }

    private static ushort OnesComplementSum(ReadOnlySpan<byte> data) =>
        FinalizeSum(AddBytesToSum(0, data));

    private static uint AddBytesToSum(uint sum, ReadOnlySpan<byte> data)
    {
        int i = 0;
        int len = data.Length;
        while (i + 1 < len)
        {
            sum += (uint)((data[i] << 8) | data[i + 1]);
            i += 2;
        }
        if (i < len)
            sum += (uint)(data[i] << 8);
        return sum;
    }

    private static ushort FinalizeSum(uint sum)
    {
        while ((sum >> 16) != 0)
            sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }
}
