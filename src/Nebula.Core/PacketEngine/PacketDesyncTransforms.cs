using System.Buffers.Binary;

namespace Nebula.Core.PacketEngine;

/// <summary>Способ «отравления» фейкового пакета (чтобы DPI его проглотил, а сервер отбросил).</summary>
public enum FakePoisonMode
{
    BadTimestamp,
    BadSeqAck,
    LowTtl,
    BadChecksum,
    AutoTtl,
    BadMd5Sig,
    HybridTtlMd5,
    BadAckOnly,
    HybridTsMd5,
    HybridBadAckAutoTtl
}

/// <summary>Метод сегментации реального TLS ClientHello / HTTP пакета.</summary>
public enum TcpSplitMode
{
    None,
    MultiSplit,
    Disorder,
    SeqOverlap,
    HostFakeSplit,
    MicroDisorder,
    FakeDisorder,
    HostFakeDisorder
}

/// <summary>Описатель одного нативного рецепта обхода DPI в движке Nebula v3.2.</summary>
public sealed record NativeDesyncRecipe(
    string Id,
    string Name,
    string Tag,
    string Description,
    bool RequiresTcpTimestamps,
    bool SendFakeStun,
    bool SendFakeZero4,
    bool SendFakeTls,
    string FakeTlsSni,
    FakePoisonMode PoisonMode,
    int FakeRepeats,
    byte FakeTtl,
    TcpSplitMode SplitMode,
    bool SplitAtPos1,
    bool SplitAtMidSld,
    bool SplitAtSldEdges,
    bool ZeroIpId,
    int QuicFakeRepeats,
    bool QuicUpgradeV2,
    bool QuicPadUdp,
    bool SplitTlsRecord = false,
    int SeqOverlapBytes = 661,
    int TlsRecordSplitCount = 2,
    bool RotateWhiteSni = false);

/// <summary>
/// Чистые алгоритмы пакетной десинхронизации Nebula v3.0:
/// Fake TLS 1.3 / STUN / Zero4 (BadTimestamp, BadSeqAck, LowTtl, BadChecksum),
/// MultiSplit, Disorder (обратный порядок сегментов), SeqOverlap, HostFakeSplit,
/// YouTube 4K TCP Window Clamp, QUIC Fake / v2 Patch / UDP Padding и локальный RST.
/// Все функции детерминированно возвращают готовые сырые IP-пакеты с валидными контрольными суммами.
/// </summary>
public static class PacketDesyncTransforms
{
    /// <summary>
    /// Строит серию выходных пакетов для десинхронизации TCP TLS ClientHello или HTTP Request.
    /// Возвращает также seqDelta (+5 при активации TLS Record Split, иначе 0) для точной трансляции Seq/Ack потока.
    /// </summary>
    public static List<byte[]> BuildTcpDesyncPackets(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        in L7InspectResult l7,
        NativeDesyncRecipe recipe,
        byte? observedServerTtl = null,
        bool serverConfirmedTimestamps = true) =>
        BuildTcpDesyncPackets(originalPacket, in parsed, in l7, recipe, out _, observedServerTtl, serverConfirmedTimestamps);

    public static List<byte[]> BuildTcpDesyncPackets(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        in L7InspectResult l7,
        NativeDesyncRecipe recipe,
        out int seqDelta,
        byte? observedServerTtl = null,
        bool serverConfirmedTimestamps = true) =>
        BuildTcpDesyncPackets(originalPacket, in parsed, in l7, recipe, out seqDelta, out _, observedServerTtl, serverConfirmedTimestamps);

    private static readonly string[] RotatingWhiteSnis =
    [
        "www.sferum.ru",
        "max.ru",
        "5ka.ru",
        "yandex.ru",
        "vk.com",
        "ozon.ru",
        "rutube.ru",
        "www.google.com"
    ];

    public static bool UsesAutoTtl(FakePoisonMode mode) =>
        mode is FakePoisonMode.AutoTtl or FakePoisonMode.HybridTtlMd5 or FakePoisonMode.HybridBadAckAutoTtl;

    public static List<byte[]> BuildTcpDesyncPackets(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        in L7InspectResult l7,
        NativeDesyncRecipe recipe,
        out int seqDelta,
        out int tlsRecord2Boundary,
        byte? observedServerTtl = null,
        bool serverConfirmedTimestamps = true)
    {
        seqDelta = 0;
        tlsRecord2Boundary = 0;
        var output = new List<byte[]>(20);
        if (!parsed.IsValid || parsed.Protocol != L4Protocol.Tcp || parsed.PayloadLength < 4)
            return output;

        // 0. Опциональный Multi-Record TLS Split (2, 3 или 4 валидные TLS-записи) или HTTP hOsT: обфускация
        byte[]? workPacketBuf = null;
        ParsedIpPacket workParsed = parsed;
        L7InspectResult workL7 = l7;
        ReadOnlySpan<byte> workPacket = originalPacket;
        int[]? tlsRecordBoundaries = null;

        int targetRecordCount = recipe.SplitTlsRecord ? Math.Clamp(recipe.TlsRecordSplitCount, 2, 4) : 1;
        if (targetRecordCount >= 2
            && l7.Kind == L7PayloadKind.TlsClientHello
            && l7.HostOffsetInPayload > 10
            && l7.HostLength > 2
            && parsed.PayloadLength <= 1350)
        {
            var payloadSpan = originalPacket.Slice(parsed.PayloadOffset, parsed.PayloadLength);
            if (TrySplitTlsRecordMulti(payloadSpan, l7.HostOffsetInPayload, l7.HostLength, targetRecordCount, out var multiRecordsPayload, out var boundaries))
            {
                workPacketBuf = new byte[parsed.PayloadOffset + multiRecordsPayload.Length];
                originalPacket[..parsed.PayloadOffset].CopyTo(workPacketBuf);
                multiRecordsPayload.CopyTo(workPacketBuf.AsSpan(parsed.PayloadOffset));
                PatchIpLengthAndId(workPacketBuf, parsed.IsIPv6, parsed.IpHeaderLength, recipe.ZeroIpId, 0);
                PacketParser.ComputeChecksums(workPacketBuf);

                workPacket = workPacketBuf;
                workParsed = PacketParser.Parse(workPacketBuf);
                tlsRecordBoundaries = boundaries;
                tlsRecord2Boundary = boundaries[0];
                seqDelta = 5 * boundaries.Length;
            }
        }
        else if (l7.Kind == L7PayloadKind.HttpRequest && l7.HostOffsetInPayload > 7)
        {
            // RFC 9110: заголовки HTTP регистронезависимы — меняем "Host:" на "hOsT:" против сигнатурного HTTP DPI
            workPacketBuf = originalPacket[..parsed.TotalLength].ToArray();
            ObfuscateHttpHostHeaderInPlace(workPacketBuf.AsSpan(parsed.PayloadOffset, parsed.PayloadLength));
            PacketParser.ComputeChecksums(workPacketBuf);
            workPacket = workPacketBuf;
            workParsed = PacketParser.Parse(workPacketBuf);
        }

        // В режиме FakeDisorder фейки вставляются МЕЖДУ сегментами (tail -> fakes -> head),
        // чтобы stateful DPI, буферизующий хвост, первым делом принял белый фейк на Seq=S!
        var fakeTarget = recipe.SplitMode == TcpSplitMode.FakeDisorder
            ? new List<byte[]>(12)
            : output;

        // 1. Fake STUN decoy (всегда через безопасный BadSeqAck/BadAckOnly/MD5Sig/Hybrid, чтобы никогда не протёк в TLS-поток сервера)
        if (recipe.SendFakeStun)
        {
            var stunPayload = SyntheticPackets.BuildFakeStunBindingRequest();
            var stunPoison = recipe.PoisonMode is FakePoisonMode.LowTtl or FakePoisonMode.AutoTtl
                or FakePoisonMode.BadMd5Sig or FakePoisonMode.HybridTtlMd5
                or FakePoisonMode.BadAckOnly or FakePoisonMode.HybridTsMd5 or FakePoisonMode.HybridBadAckAutoTtl
                ? recipe.PoisonMode
                : FakePoisonMode.BadSeqAck;
            int reps = Math.Clamp(recipe.FakeRepeats / 2, 1, 6);
            for (int r = 0; r < reps; r++)
                fakeTarget.Add(BuildPoisonedTcpFake(workPacket, workParsed, stunPayload, stunPoison, recipe.FakeTtl, observedServerTtl, serverConfirmedTimestamps, r));
        }

        // 2. Fake Zero4 decoy (приём против жёсткого ТСПУ)
        if (recipe.SendFakeZero4)
        {
            ReadOnlySpan<byte> zero4 = [0x00, 0x00, 0x00, 0x00];
            int reps = Math.Clamp(recipe.FakeRepeats / 2, 1, 6);
            for (int r = 0; r < reps; r++)
                fakeTarget.Add(BuildPoisonedTcpFake(workPacket, workParsed, zero4, FakePoisonMode.BadSeqAck, recipe.FakeTtl, observedServerTtl, serverConfirmedTimestamps, r));
        }

        // 3. Fake TLS 1.3 ClientHello с выбранным белым SNI (или ротацией 8 разных белых SNI в одном пакете!)
        if (recipe.SendFakeTls && l7.Kind == L7PayloadKind.TlsClientHello)
        {
            int fakeSize = Math.Max(517, Math.Min(workParsed.PayloadLength, 680));
            int reps = Math.Clamp(recipe.FakeRepeats, 1, 16);
            byte[]? singleFake = recipe.RotateWhiteSni
                ? null
                : SyntheticPackets.BuildFakeTlsClientHello(recipe.FakeTlsSni, fakeSize);

            for (int r = 0; r < reps; r++)
            {
                var fakeTls = singleFake ?? SyntheticPackets.BuildFakeTlsClientHello(RotatingWhiteSnis[r % RotatingWhiteSnis.Length], fakeSize);
                fakeTarget.Add(BuildPoisonedTcpFake(workPacket, workParsed, fakeTls, recipe.PoisonMode, recipe.FakeTtl, observedServerTtl, serverConfirmedTimestamps, r));
            }
        }

        // 4. Сегментация реального пакета (MultiSplit / Disorder / FakeDisorder / MicroDisorder / Safe Deep SeqOverlap / HostFakeSplit / HostFakeDisorder)
        List<int> splitPoints;
        if (tlsRecordBoundaries is { Length: > 0 })
        {
            var pts = new SortedSet<int>();
            if (recipe.SplitAtPos1 && workParsed.PayloadLength > 2)
                pts.Add(1);
            foreach (var b in tlsRecordBoundaries)
            {
                if (b > 1 && b < workParsed.PayloadLength)
                    pts.Add(b);
            }
            splitPoints = [.. pts];
        }
        else if (recipe.SplitMode == TcpSplitMode.MicroDisorder)
        {
            splitPoints = ComputeMicroSplitPoints(workParsed.PayloadLength, workL7);
        }
        else
        {
            splitPoints = ComputeSplitPoints(workParsed.PayloadLength, workL7, recipe);
        }

        if (recipe.SplitMode == TcpSplitMode.None || splitPoints.Count == 0)
        {
            if (recipe.SplitMode == TcpSplitMode.FakeDisorder && fakeTarget.Count > 0)
                output.AddRange(fakeTarget);

            var clone = workPacket[..workParsed.TotalLength].ToArray();
            if (recipe.ZeroIpId && !workParsed.IsIPv6)
            {
                clone[4] = 0;
                clone[5] = 0;
            }
            // Всегда пересчитываем контрольные суммы перед отправкой с IpChecksum/TcpChecksum=true (защита от NIC offload!)
            PacketParser.ComputeChecksums(clone);
            output.Add(clone);
            return output;
        }

        if (recipe.SplitMode is TcpSplitMode.HostFakeSplit or TcpSplitMode.HostFakeDisorder
            && seqDelta == 0 && workL7.HostOffsetInPayload > 0 && workL7.HostLength > 2)
        {
            BuildHostFakeSplitSegments(
                output, workPacket, workParsed, workL7, recipe, observedServerTtl, serverConfirmedTimestamps,
                reverseOrder: recipe.SplitMode == TcpSplitMode.HostFakeDisorder);
            return output;
        }

        if (recipe.SplitMode == TcpSplitMode.SeqOverlap && splitPoints.Count >= 1)
        {
            // Для безопасного SeqOverlap на 1-м сегменте выбираем точку разреза внутри SNI (midSld), а не pos=1
            int overlapSplitPos = ChooseSeqOverlapSplitPoint(workParsed.PayloadLength, workL7, splitPoints);
            BuildSeqOverlapSegments(output, workPacket, workParsed, overlapSplitPos, recipe);
            return output;
        }

        // MultiSplit / Disorder / FakeDisorder / MicroDisorder
        var segments = SliceTcpPayloadIntoPackets(workPacket, workParsed, splitPoints, recipe.ZeroIpId);
        if (recipe.SplitMode == TcpSplitMode.FakeDisorder && segments.Count >= 2)
        {
            // Сначала хвост(ы) в обратном порядке -> затем отравленный фейк на Seq=S -> затем реальная голова на Seq=S
            for (int i = segments.Count - 1; i >= 1; i--)
                output.Add(segments[i]);
            output.AddRange(fakeTarget);
            output.Add(segments[0]);
        }
        else if (recipe.SplitMode is TcpSplitMode.Disorder or TcpSplitMode.MicroDisorder or TcpSplitMode.FakeDisorder)
        {
            if (recipe.SplitMode == TcpSplitMode.FakeDisorder && fakeTarget.Count > 0)
                output.AddRange(fakeTarget);

            // Отправляем сегменты в обратном порядке (tail -> head): stateless и ограниченные stateful DPI не собирают SNI!
            for (int i = segments.Count - 1; i >= 0; i--)
                output.Add(segments[i]);
        }
        else
        {
            output.AddRange(segments);
        }

        return output;
    }

    /// <summary>
    /// Разрезает одиночную TLS Handshake запись (0x16 0x03 0x01 LL) на 2 валидные TLS-записи прямо в середине домена SNI.
    /// </summary>
    public static bool TrySplitTlsRecordInMiddleOfSni(
        ReadOnlySpan<byte> tlsRecord,
        int hostOffsetInPayload,
        int hostLength,
        out byte[] twoRecordsPayload,
        out int record2Offset)
    {
        if (TrySplitTlsRecordMulti(tlsRecord, hostOffsetInPayload, hostLength, recordCount: 2, out twoRecordsPayload, out var boundaries)
            && boundaries.Length == 1)
        {
            record2Offset = boundaries[0];
            return true;
        }

        twoRecordsPayload = [];
        record2Offset = 0;
        return false;
    }

    /// <summary>
    /// Разрезает TLS ClientHello на 2, 3 или 4 валидные RFC 5246/8446 TLS-записи:
    /// - 2 записи (+5 Б): разрез ровно в середине SNI;
    /// - 3 записи (+10 Б): разрез сразу после заголовка Handshake (+2) и в середине SNI;
    /// - 4 записи (+15 Б): разрез после Handshake (+2), на старте SNI и в середине SNI.
    /// Пробивает даже stateful ТСПУ нового поколения, умеющие склеивать 2 TLS-записи!
    /// </summary>
    public static bool TrySplitTlsRecordMulti(
        ReadOnlySpan<byte> tlsRecord,
        int hostOffsetInPayload,
        int hostLength,
        int recordCount,
        out byte[] multiRecordPayload,
        out int[] recordBoundaries)
    {
        multiRecordPayload = [];
        recordBoundaries = [];

        if (tlsRecord.Length < 48 || tlsRecord[0] != 0x16 || tlsRecord[1] != 0x03)
            return false;

        int recLen = BinaryPrimitives.ReadUInt16BigEndian(tlsRecord.Slice(3, 2));
        if (5 + recLen != tlsRecord.Length)
            return false;

        int midSniBody = (hostOffsetInPayload - 5) + hostLength / 2;
        int startSniBody = hostOffsetInPayload - 5;
        if (midSniBody <= 4 || midSniBody >= recLen - 4)
            return false;

        var cuts = new SortedSet<int> { midSniBody };
        if (recordCount >= 3 && recLen > 12)
            cuts.Add(2); // Разрываем прямо внутри 4-байтного заголовка Handshake (тип + длина ClientHello)!
        if (recordCount >= 4 && startSniBody > 4 && startSniBody < midSniBody)
            cuts.Add(startSniBody);

        var cutList = cuts.ToList();
        int totalChunks = cutList.Count + 1;
        multiRecordPayload = new byte[recLen + 5 * totalChunks];
        recordBoundaries = new int[cutList.Count];

        int bodyStart = 0;
        int outPos = 0;
        for (int i = 0; i < totalChunks; i++)
        {
            int bodyEnd = i < cutList.Count ? cutList[i] : recLen;
            int chunkLen = bodyEnd - bodyStart;

            if (i > 0)
                recordBoundaries[i - 1] = outPos;

            multiRecordPayload[outPos] = 0x16;
            multiRecordPayload[outPos + 1] = tlsRecord[1];
            multiRecordPayload[outPos + 2] = tlsRecord[2];
            BinaryPrimitives.WriteUInt16BigEndian(multiRecordPayload.AsSpan(outPos + 3, 2), (ushort)chunkLen);
            tlsRecord.Slice(5 + bodyStart, chunkLen).CopyTo(multiRecordPayload.AsSpan(outPos + 5));

            outPos += 5 + chunkLen;
            bodyStart = bodyEnd;
        }

        return true;
    }

    private static void ObfuscateHttpHostHeaderInPlace(Span<byte> httpPayload)
    {
        // Ищем "\r\nHost:" (регистронезависимо) и меняем на "\r\nhOsT:"
        int limit = Math.Min(httpPayload.Length - 7, 1024);
        for (int i = 0; i <= limit; i++)
        {
            if (httpPayload[i] == '\r' && httpPayload[i + 1] == '\n'
                && (httpPayload[i + 2] == 'H' || httpPayload[i + 2] == 'h')
                && (httpPayload[i + 3] == 'o' || httpPayload[i + 3] == 'O')
                && (httpPayload[i + 4] == 's' || httpPayload[i + 4] == 'S')
                && (httpPayload[i + 5] == 't' || httpPayload[i + 5] == 'T')
                && httpPayload[i + 6] == ':')
            {
                httpPayload[i + 2] = (byte)'h';
                httpPayload[i + 3] = (byte)'O';
                httpPayload[i + 4] = (byte)'s';
                httpPayload[i + 5] = (byte)'T';
                return;
            }
        }
    }

    /// <summary>Нарезает SNI на микро-сегменты по 2-3 байта (для обратного MicroDisorder против stateful DPI).</summary>
    private static List<int> ComputeMicroSplitPoints(int payloadLen, in L7InspectResult l7)
    {
        var points = new SortedSet<int>();
        if (payloadLen <= 4)
            return [];

        points.Add(1);
        if (l7.HostOffsetInPayload > 1 && l7.HostLength > 2)
        {
            int hostStart = l7.HostOffsetInPayload;
            int hostEnd = Math.Min(payloadLen - 1, hostStart + l7.HostLength);
            int step = Math.Max(2, l7.HostLength / 5);
            for (int p = hostStart; p < hostEnd && points.Count < 7; p += step)
            {
                if (p > 1 && p < payloadLen - 1)
                    points.Add(p);
            }
        }
        else if (payloadLen > 12)
        {
            points.Add(4);
            points.Add(8);
        }

        return [.. points];
    }

    /// <summary>Сдвигает TCP Seq (исходящие) или TCP Ack + SACK (входящие) для потоков с TLS Record Split (+5 байт).</summary>
    public static void AdjustTcpSeqAckInPlace(
        Span<byte> packet,
        in ParsedIpPacket parsed,
        int delta,
        bool isOutbound,
        uint clientHelloBaseSeq = 0,
        int tlsRecord2Boundary = 0)
    {
        if (!parsed.IsValid || parsed.Protocol != L4Protocol.Tcp || delta == 0)
            return;

        if (isOutbound)
        {
            uint newSeq = unchecked(parsed.TcpSeq + (uint)delta);
            BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(parsed.L4Offset + 4, 4), newSeq);
        }
        else
        {
            if ((parsed.TcpFlags & TcpFlags.Syn) != 0)
                return;

            // 5 лишних байт появляются только начиная со 2-й TLS-записи (clientHelloBaseSeq + tlsRecord2Boundary).
            // Промежуточные частичные ACK за 1-ю запись (<= boundary) не сдвигаем, чтобы не откатывать окно назад!
            uint shiftThreshold = clientHelloBaseSeq == 0
                ? 0u
                : unchecked(clientHelloBaseSeq + (uint)Math.Max(0, tlsRecord2Boundary));

            if ((parsed.TcpFlags & TcpFlags.Ack) != 0
                && (clientHelloBaseSeq == 0 || SeqAfter(parsed.TcpAck, shiftThreshold)))
            {
                uint newAck = TranslateInboundSeq(parsed.TcpAck, shiftThreshold, delta);
                BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(parsed.L4Offset + 8, 4), newAck);
            }

            // Корректируем SACK-блоки (TCP Option Kind=5), если сервер их прислал
            int pos = parsed.L4Offset + 20;
            int end = parsed.L4Offset + parsed.L4HeaderLength;
            while (pos < end)
            {
                byte kind = packet[pos];
                if (kind == 0) break;
                if (kind == 1) { pos++; continue; }
                if (pos + 1 >= end) break;
                byte len = packet[pos + 1];
                if (len < 2 || pos + len > end) break;

                if (kind == 5 && len >= 10)
                {
                    for (int s = pos + 2; s + 8 <= pos + len; s += 8)
                    {
                        uint left = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(s, 4));
                        uint right = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(s + 4, 4));
                        if (clientHelloBaseSeq == 0 || SeqAfter(left, shiftThreshold))
                            BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(s, 4), TranslateInboundSeq(left, shiftThreshold, delta));
                        if (clientHelloBaseSeq == 0 || SeqAfter(right, shiftThreshold))
                            BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(s + 4, 4), TranslateInboundSeq(right, shiftThreshold, delta));
                    }
                }

                pos += len;
            }
        }

        PacketParser.ComputeChecksums(packet[..parsed.TotalLength]);
    }

    private static uint TranslateInboundSeq(uint seq, uint shiftThreshold, int delta)
    {
        uint shifted = unchecked(seq - (uint)delta);
        if (shiftThreshold != 0 && SeqAfter(shiftThreshold, shifted))
            return shiftThreshold;
        return shifted;
    }

    public static bool SeqAfter(uint a, uint b) => unchecked((int)(a - b)) > 0;

    /// <summary>Строит серию выходных пакетов для десинхронизации UDP:443 QUIC Initial.</summary>
    public static List<byte[]> BuildQuicDesyncPackets(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        NativeDesyncRecipe recipe)
    {
        var output = new List<byte[]>(12);
        if (!parsed.IsValid || parsed.Protocol != L4Protocol.Udp || parsed.PayloadLength < 64)
            return output;

        // 1. Fake QUIC Initial приманки
        int fakeReps = Math.Clamp(recipe.QuicFakeRepeats, 0, 14);
        for (int r = 0; r < fakeReps; r++)
        {
            var fakePayload = SyntheticPackets.BuildFakeQuicInitial(quicV2: recipe.QuicUpgradeV2 && (r % 2 == 1), totalSize: 1250);
            var fakePkt = BuildUdpPacketWithPayload(originalPacket, parsed, fakePayload, ttlOverride: recipe.FakeTtl > 0 ? recipe.FakeTtl : (byte)5);
            output.Add(fakePkt);
        }

        // 2. Реальный пакет (опционально с UDP-паддингом до ~1280..1320 байт)
        if (recipe.QuicPadUdp && parsed.PayloadLength < 1280)
        {
            int paddedLen = Math.Min(1300, parsed.PayloadLength + 32);
            var paddedPayload = new byte[paddedLen];
            originalPacket.Slice(parsed.PayloadOffset, parsed.PayloadLength).CopyTo(paddedPayload);
            output.Add(BuildUdpPacketWithPayload(originalPacket, parsed, paddedPayload, ttlOverride: null));
        }
        else
        {
            var realCopy = originalPacket[..parsed.TotalLength].ToArray();
            PacketParser.ComputeChecksums(realCopy);
            output.Add(realCopy);
        }

        return output;
    }

    /// <summary>Строит фейковые UDP-приманки для Discord Voice / STUN / GameFilter UDP.</summary>
    public static List<byte[]> BuildUdpDecoyPackets(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        bool isStunOrDiscord,
        int repeats,
        byte fakeTtl = 5)
    {
        var output = new List<byte[]>(repeats + 1);
        int count = Math.Clamp(repeats, 1, 12);
        for (int i = 0; i < count; i++)
        {
            var decoy = isStunOrDiscord
                ? SyntheticPackets.BuildFakeStunBindingRequest()
                : SyntheticPackets.BuildFakeGameUdpDecoy(1200);
            output.Add(BuildUdpPacketWithPayload(originalPacket, parsed, decoy, ttlOverride: fakeTtl));
        }

        var realCopy = originalPacket[..parsed.TotalLength].ToArray();
        PacketParser.ComputeChecksums(realCopy);
        output.Add(realCopy);
        return output;
    }

    /// <summary>
    /// Зажимает TCP Window Size (для обхода 16 КБ троттлинга YouTube / googlevideo.com),
    /// изменяя пакет на месте и пересчитывая контрольную сумму.
    /// </summary>
    public static void ClampTcpWindowInPlace(Span<byte> packet, in ParsedIpPacket parsed, ushort clampedWindow)
    {
        if (!parsed.IsValid || parsed.Protocol != L4Protocol.Tcp)
            return;

        if (parsed.TcpWindow <= clampedWindow)
            return;

        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(parsed.L4Offset + 14, 2), clampedWindow);
        PacketParser.ComputeChecksums(packet[..parsed.TotalLength]);
    }

    /// <summary>
    /// Генерирует локальный TCP RST-пакет (от имени сервера клиенту) при обнаружении тихого дропа ТСПУ,
    /// чтобы браузер мгновенно повторил запрос уже по новому рецепту оркестратора.
    /// </summary>
    public static byte[] BuildLocalRstToClient(ReadOnlySpan<byte> outboundClientPacket, in ParsedIpPacket parsed)
    {
        int ipHdr = parsed.IsIPv6 ? 40 : 20;
        var rst = new byte[ipHdr + 20];

        if (!parsed.IsIPv6)
        {
            rst[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(2, 2), (ushort)rst.Length);
            rst[6] = 0x40; // DF
            rst[8] = 64;   // TTL
            rst[9] = 6;    // TCP
            // Меняем местами Src и Dst IP
            outboundClientPacket.Slice(16, 4).CopyTo(rst.AsSpan(12, 4));
            outboundClientPacket.Slice(12, 4).CopyTo(rst.AsSpan(16, 4));
        }
        else
        {
            rst[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(4, 2), 20);
            rst[6] = 6;  // TCP
            rst[7] = 64; // HopLimit
            outboundClientPacket.Slice(24, 16).CopyTo(rst.AsSpan(8, 16));
            outboundClientPacket.Slice(8, 16).CopyTo(rst.AsSpan(24, 16));
        }

        // TCP header (меняем порты, Seq = client.Ack, Ack = client.Seq + payloadLen, Flags = RST|ACK)
        BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(ipHdr, 2), parsed.DstPort);
        BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(ipHdr + 2, 2), parsed.SrcPort);
        BinaryPrimitives.WriteUInt32BigEndian(rst.AsSpan(ipHdr + 4, 4), parsed.TcpAck);
        BinaryPrimitives.WriteUInt32BigEndian(rst.AsSpan(ipHdr + 8, 4), parsed.TcpSeq + (uint)parsed.PayloadLength);
        rst[ipHdr + 12] = 0x50; // DataOffset = 20 bytes
        rst[ipHdr + 13] = (byte)(TcpFlags.Rst | TcpFlags.Ack);

        PacketParser.ComputeChecksums(rst);
        return rst;
    }

    private static List<int> ComputeSplitPoints(int payloadLen, in L7InspectResult l7, NativeDesyncRecipe recipe)
    {
        var points = new SortedSet<int>();
        if (payloadLen <= 2)
            return [];

        if (l7.Kind == L7PayloadKind.HttpRequest)
        {
            // method+2 (например, "GE" | "T /...")
            if (payloadLen > 3)
                points.Add(2);
            if (l7.HostOffsetInPayload > 2 && l7.HostLength > 2)
                points.Add(l7.HostOffsetInPayload + l7.HostLength / 2);
        }
        else
        {
            if (recipe.SplitAtPos1 && payloadLen > 2)
                points.Add(1);

            if (l7.HostOffsetInPayload > 0 && l7.HostLength > 2)
            {
                int hostStart = l7.HostOffsetInPayload;
                int hostEnd = hostStart + l7.HostLength;
                int midHost = hostStart + l7.HostLength / 2;

                if (recipe.SplitAtMidSld && midHost > 1 && midHost < payloadLen)
                    points.Add(midHost);

                if (recipe.SplitAtSldEdges)
                {
                    if (hostStart > 1 && hostStart < payloadLen)
                        points.Add(hostStart);
                    if (hostStart + 3 < hostEnd && hostStart + 3 < payloadLen)
                        points.Add(hostStart + 3);
                    if (hostEnd - 1 > hostStart && hostEnd - 1 < payloadLen)
                        points.Add(hostEnd - 1);
                }
            }
            else if (payloadLen > 8 && points.Count == 0)
            {
                points.Add(2);
            }
        }

        return [.. points];
    }

    private static List<byte[]> SliceTcpPayloadIntoPackets(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        IReadOnlyList<int> splitPoints,
        bool zeroIpId)
    {
        var result = new List<byte[]>(splitPoints.Count + 1);
        int hdrLen = parsed.PayloadOffset;
        int start = 0;

        for (int i = 0; i <= splitPoints.Count; i++)
        {
            int end = i < splitPoints.Count ? splitPoints[i] : parsed.PayloadLength;
            int segLen = end - start;
            if (segLen <= 0)
                continue;

            var pkt = new byte[hdrLen + segLen];
            originalPacket[..hdrLen].CopyTo(pkt);
            originalPacket.Slice(hdrLen + start, segLen).CopyTo(pkt.AsSpan(hdrLen));

            PatchIpLengthAndId(pkt, parsed.IsIPv6, parsed.IpHeaderLength, zeroIpId, (ushort)(i + 1));

            // Смещаем TCP Seq на смещение сегмента
            uint segSeq = unchecked(parsed.TcpSeq + (uint)start);
            BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.L4Offset + 4, 4), segSeq);

            // Снимаем PSH на промежуточных сегментах, оставляем на последнем
            if (i < splitPoints.Count)
                pkt[parsed.L4Offset + 13] = (byte)(pkt[parsed.L4Offset + 13] & ~(byte)TcpFlags.Psh);

            PacketParser.ComputeChecksums(pkt);
            result.Add(pkt);
            start = end;
        }

        return result;
    }

    private static int ChooseSeqOverlapSplitPoint(int payloadLen, in L7InspectResult l7, IReadOnlyList<int> splitPoints)
    {
        if (l7.HostOffsetInPayload > 1 && l7.HostLength > 2)
        {
            int mid = l7.HostOffsetInPayload + l7.HostLength / 2;
            if (mid > 1 && mid < payloadLen - 1)
                return mid;
        }

        // Ищем точку > 1, чтобы 1-й сегмент нёс осмысленную часть заголовка, а SNI оказался разрезан
        foreach (var pt in splitPoints)
        {
            if (pt > 1 && pt < payloadLen - 1)
                return pt;
        }

        return Math.Clamp(splitPoints[0], 1, payloadLen - 1);
    }

    private static void BuildSeqOverlapSegments(
        List<byte[]> output,
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        int splitPos,
        NativeDesyncRecipe recipe)
    {
        int hdrLen = parsed.PayloadOffset;
        int firstLen = Math.Clamp(splitPos, 1, parsed.PayloadLength - 1);
        int tailLen = parsed.PayloadLength - firstLen;

        // БЕЗОПАСНЫЙ ГЛУБОКИЙ SeqOverlap НА 1-М СЕГМЕНТЕ (RFC 793, 0% риска порчи TLS при переупорядочивании пакетов!):
        // Все фейковые байты лежат СТРОГО ЛЕВЕЕ RCV.NXT (Seq = S - overlapLen .. S - 1).
        // Начиная с Seq = S лежат 100% реальные байты [0..firstLen].
        // Даже если seg2 придёт на Cloudflare/Discord РАНЬШЕ seg1, сервер безусловно обрежет [S - overlapLen .. S - 1]
        // и соберёт байт-в-байт исходный ClientHello без единого повреждённого байта!
        int maxMtuSafeOverlap = Math.Max(0, 1440 - hdrLen - firstLen);
        int desiredOverlap = Math.Clamp(recipe.SeqOverlapBytes, 64, 680);
        int overlapLen = Math.Min(desiredOverlap, maxMtuSafeOverlap);

        if (overlapLen >= 64)
        {
            var fakePattern = SyntheticPackets.BuildFakeTlsClientHello(recipe.FakeTlsSni, Math.Max(517, overlapLen));
            var seg1 = new byte[hdrLen + overlapLen + firstLen];
            originalPacket[..hdrLen].CopyTo(seg1);
            fakePattern.AsSpan(0, overlapLen).CopyTo(seg1.AsSpan(hdrLen));
            originalPacket.Slice(hdrLen, firstLen).CopyTo(seg1.AsSpan(hdrLen + overlapLen));

            PatchIpLengthAndId(seg1, parsed.IsIPv6, parsed.IpHeaderLength, recipe.ZeroIpId, 1);
            uint overlapSeq = unchecked(parsed.TcpSeq - (uint)overlapLen);
            BinaryPrimitives.WriteUInt32BigEndian(seg1.AsSpan(parsed.L4Offset + 4, 4), overlapSeq);
            seg1[parsed.L4Offset + 13] = (byte)(seg1[parsed.L4Offset + 13] & ~(byte)TcpFlags.Psh);
            PacketParser.ComputeChecksums(seg1);
            output.Add(seg1);
        }
        else
        {
            // Фоллбэк, если 1-й сегмент уже занимает почти весь MTU: чистый разрез без порчи
            output.Add(SliceSingleTcpSegment(originalPacket, parsed, 0, firstLen, recipe.ZeroIpId, clearPsh: true, ipIdOffset: 1));
        }

        // Сегмент 2: чистый реальный хвост [firstLen..end] с точным Seq = S + firstLen
        output.Add(SliceSingleTcpSegment(originalPacket, parsed, firstLen, tailLen, recipe.ZeroIpId, clearPsh: false, ipIdOffset: 2));
    }

    private static void BuildHostFakeSplitSegments(
        List<byte[]> output,
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        in L7InspectResult l7,
        NativeDesyncRecipe recipe,
        byte? observedServerTtl,
        bool serverConfirmedTimestamps,
        bool reverseOrder = false)
    {
        int hostStart = l7.HostOffsetInPayload;
        int hostLen = l7.HostLength;
        int hostEnd = hostStart + hostLen;

        byte[]? pre = hostStart > 0
            ? SliceSingleTcpSegment(originalPacket, parsed, 0, hostStart, recipe.ZeroIpId, clearPsh: true, ipIdOffset: 1)
            : null;

        // Отравленный фейк на месте SNI с поддельным доменом (www.google.com / sferum / vk / max)
        var fakeHostBytes = System.Text.Encoding.ASCII.GetBytes(recipe.FakeTlsSni);
        var fakeSlice = new byte[hostLen];
        for (int i = 0; i < hostLen; i++)
            fakeSlice[i] = fakeHostBytes[i % fakeHostBytes.Length];

        var fakeHostPkt = BuildPoisonedTcpFakeAtOffset(
            originalPacket, parsed, fakeSlice, hostStart, recipe.PoisonMode, recipe.FakeTtl, observedServerTtl, serverConfirmedTimestamps);

        int mid = hostStart + hostLen / 2;
        var sni1 = SliceSingleTcpSegment(originalPacket, parsed, hostStart, mid - hostStart, recipe.ZeroIpId, clearPsh: true, ipIdOffset: 2);
        var sni2 = SliceSingleTcpSegment(originalPacket, parsed, mid, hostEnd - mid, recipe.ZeroIpId, clearPsh: true, ipIdOffset: 3);
        byte[]? tail = hostEnd < parsed.PayloadLength
            ? SliceSingleTcpSegment(originalPacket, parsed, hostEnd, parsed.PayloadLength - hostEnd, recipe.ZeroIpId, clearPsh: false, ipIdOffset: 4)
            : null;

        if (reverseOrder)
        {
            // HostFakeDisorder: хвост -> 2-я половина SNI -> отравленный фейковый SNI -> 1-я половина SNI -> префикс!
            if (tail is not null) output.Add(tail);
            output.Add(sni2);
            output.Add(fakeHostPkt);
            output.Add(sni1);
            if (pre is not null) output.Add(pre);
        }
        else
        {
            if (pre is not null) output.Add(pre);
            output.Add(fakeHostPkt);
            output.Add(sni1);
            output.Add(sni2);
            if (tail is not null) output.Add(tail);
        }
    }

    private static byte[] SliceSingleTcpSegment(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        int payloadStart,
        int length,
        bool zeroIpId,
        bool clearPsh,
        ushort ipIdOffset)
    {
        int hdrLen = parsed.PayloadOffset;
        var pkt = new byte[hdrLen + length];
        originalPacket[..hdrLen].CopyTo(pkt);
        originalPacket.Slice(hdrLen + payloadStart, length).CopyTo(pkt.AsSpan(hdrLen));
        PatchIpLengthAndId(pkt, parsed.IsIPv6, parsed.IpHeaderLength, zeroIpId, ipIdOffset);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.L4Offset + 4, 4), unchecked(parsed.TcpSeq + (uint)payloadStart));
        if (clearPsh)
            pkt[parsed.L4Offset + 13] = (byte)(pkt[parsed.L4Offset + 13] & ~(byte)TcpFlags.Psh);
        PacketParser.ComputeChecksums(pkt);
        return pkt;
    }

    private static byte[] BuildPoisonedTcpFake(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        ReadOnlySpan<byte> fakePayload,
        FakePoisonMode poisonMode,
        byte fakeTtl,
        byte? observedServerTtl,
        bool serverConfirmedTimestamps,
        int repeatIndex)
    {
        return BuildPoisonedTcpFakeAtOffset(
            originalPacket, parsed, fakePayload, seqOffset: 0, poisonMode, fakeTtl, observedServerTtl, serverConfirmedTimestamps, repeatIndex);
    }

    private static byte[] BuildPoisonedTcpFakeAtOffset(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        ReadOnlySpan<byte> fakePayload,
        int seqOffset,
        FakePoisonMode poisonMode,
        byte fakeTtl,
        byte? observedServerTtl,
        bool serverConfirmedTimestamps,
        int repeatIndex = 0)
    {
        // Применяем выбранный метод отравления, чтобы сервер гарантированно отбросил фейк
        var effectiveMode = poisonMode;
        bool hasConfirmedTs = parsed.TcpTimestampValOffset > 0 && serverConfirmedTimestamps;
        if (effectiveMode == FakePoisonMode.BadTimestamp && !hasConfirmedTs)
            effectiveMode = FakePoisonMode.BadSeqAck; // Безопасный фоллбэк, если сервер/маршрут не подтвердил TCP Timestamps!
        if (effectiveMode == FakePoisonMode.BadMd5Sig && parsed.L4HeaderLength + 20 > 60)
            effectiveMode = FakePoisonMode.BadAckOnly;
        if (effectiveMode == FakePoisonMode.HybridTtlMd5 && parsed.L4HeaderLength + 20 > 60)
            effectiveMode = FakePoisonMode.HybridBadAckAutoTtl;
        if (effectiveMode == FakePoisonMode.HybridTsMd5 && parsed.L4HeaderLength + 20 > 60)
            effectiveMode = hasConfirmedTs ? FakePoisonMode.BadTimestamp : FakePoisonMode.BadAckOnly;

        if (effectiveMode is FakePoisonMode.BadMd5Sig or FakePoisonMode.HybridTtlMd5 or FakePoisonMode.HybridTsMd5)
        {
            byte? hybridTtl = effectiveMode == FakePoisonMode.HybridTtlMd5
                ? ComputeAutoTtl(observedServerTtl, fakeTtl)
                : null;
            bool poisonTs = effectiveMode == FakePoisonMode.HybridTsMd5 && hasConfirmedTs;
            return BuildTcpMd5SigFake(originalPacket, parsed, fakePayload, seqOffset, repeatIndex, hybridTtl, poisonTs);
        }

        int hdrLen = parsed.PayloadOffset;
        var pkt = new byte[hdrLen + fakePayload.Length];
        originalPacket[..hdrLen].CopyTo(pkt);
        fakePayload.CopyTo(pkt.AsSpan(hdrLen));

        PatchIpLengthAndId(pkt, parsed.IsIPv6, parsed.IpHeaderLength, zeroIpId: true, (ushort)(repeatIndex + 10));
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.L4Offset + 4, 4), unchecked(parsed.TcpSeq + (uint)seqOffset));

        switch (effectiveMode)
        {
            case FakePoisonMode.BadTimestamp:
                uint origTs = BinaryPrimitives.ReadUInt32BigEndian(pkt.AsSpan(parsed.TcpTimestampValOffset, 4));
                BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.TcpTimestampValOffset, 4), unchecked(origTs - 600000u));
                PacketParser.ComputeChecksums(pkt);
                break;

            case FakePoisonMode.BadSeqAck:
                BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.L4Offset + 4, 4), unchecked(parsed.TcpSeq + (uint)seqOffset - 10000u));
                BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.L4Offset + 8, 4), unchecked(parsed.TcpAck - 66000u));
                PacketParser.ComputeChecksums(pkt);
                break;

            case FakePoisonMode.BadAckOnly:
                // Точный Seq=S (stateful ТСПУ принимает фейк в поток!), но ACK вне окна (RFC 5961 — сервер тихо отбрасывает без RST)
                BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.L4Offset + 8, 4), unchecked(parsed.TcpAck - 66000u));
                PacketParser.ComputeChecksums(pkt);
                break;

            case FakePoisonMode.HybridBadAckAutoTtl:
                // Двойная защита: точный Seq=S + ACK вне окна + AutoTTL по числу хопов до сервера
                BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.L4Offset + 8, 4), unchecked(parsed.TcpAck - 66000u));
                SetPacketTtl(pkt, parsed.IsIPv6, ComputeAutoTtl(observedServerTtl, fakeTtl));
                PacketParser.ComputeChecksums(pkt);
                break;

            case FakePoisonMode.LowTtl:
            case FakePoisonMode.AutoTtl:
                byte ttl = effectiveMode == FakePoisonMode.AutoTtl
                    ? ComputeAutoTtl(observedServerTtl, fakeTtl)
                    : Math.Clamp(fakeTtl, (byte)2, (byte)12);
                SetPacketTtl(pkt, parsed.IsIPv6, ttl);
                PacketParser.ComputeChecksums(pkt);
                break;

            case FakePoisonMode.BadChecksum:
                PacketParser.ComputeChecksums(pkt);
                // Намеренно инвертируем TCP Checksum, чтобы стек сервера отбросил фейк
                pkt[parsed.L4Offset + 16] ^= 0xFF;
                pkt[parsed.L4Offset + 17] ^= 0xFF;
                break;
        }

        return pkt;
    }

    /// <summary>
    /// Добавляет RFC 2385 TCP Option 19 (MD5 Signature, 18 байт + 2 NOP = 20 байт):
    /// ядро Linux (Cloudflare/Discord/Google/YouTube) тихо отбрасывает такой пакет без RST вне зависимости от TTL и Timestamps,
    /// а ТСПУ игнорирует неизвестную TCP-опцию и принимает белый Fake ClientHello!
    /// Опционально комбинируется с AutoTTL (HybridTtlMd5) или сдвигом TSval (HybridTsMd5).
    /// </summary>
    private static byte[] BuildTcpMd5SigFake(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        ReadOnlySpan<byte> fakePayload,
        int seqOffset,
        int repeatIndex,
        byte? ttlOverride = null,
        bool poisonTimestamp = false)
    {
        int oldHdrLen = parsed.PayloadOffset;
        int newL4HdrLen = parsed.L4HeaderLength + 20;
        int newHdrLen = parsed.L4Offset + newL4HdrLen;

        var pkt = new byte[newHdrLen + fakePayload.Length];
        originalPacket[..oldHdrLen].CopyTo(pkt);

        // Заполняем 20 новых байт TCP-опций: Option Kind=19 (MD5), Len=18, 16 случайных байт + 2 NOP
        int optPos = oldHdrLen;
        pkt[optPos] = 19;
        pkt[optPos + 1] = 18;
        System.Security.Cryptography.RandomNumberGenerator.Fill(pkt.AsSpan(optPos + 2, 16));
        pkt[optPos + 18] = 1; // NOP
        pkt[optPos + 19] = 1; // NOP

        // Обновляем Data Offset в TCP-заголовке
        pkt[parsed.L4Offset + 12] = (byte)(((newL4HdrLen / 4) << 4) | (pkt[parsed.L4Offset + 12] & 0x0F));

        if (poisonTimestamp && parsed.TcpTimestampValOffset > 0 && parsed.TcpTimestampValOffset + 4 <= oldHdrLen)
        {
            uint origTs = BinaryPrimitives.ReadUInt32BigEndian(pkt.AsSpan(parsed.TcpTimestampValOffset, 4));
            BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.TcpTimestampValOffset, 4), unchecked(origTs - 600000u));
        }

        fakePayload.CopyTo(pkt.AsSpan(newHdrLen));
        PatchIpLengthAndId(pkt, parsed.IsIPv6, parsed.IpHeaderLength, zeroIpId: true, (ushort)(repeatIndex + 10));
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(parsed.L4Offset + 4, 4), unchecked(parsed.TcpSeq + (uint)seqOffset));
        if (ttlOverride is { } ttl)
            SetPacketTtl(pkt, parsed.IsIPv6, ttl);
        PacketParser.ComputeChecksums(pkt);
        return pkt;
    }

    private static byte[] BuildUdpPacketWithPayload(
        ReadOnlySpan<byte> originalPacket,
        in ParsedIpPacket parsed,
        ReadOnlySpan<byte> payload,
        byte? ttlOverride)
    {
        int hdrLen = parsed.PayloadOffset;
        var pkt = new byte[hdrLen + payload.Length];
        originalPacket[..hdrLen].CopyTo(pkt);
        payload.CopyTo(pkt.AsSpan(hdrLen));

        PatchIpLengthAndId(pkt, parsed.IsIPv6, parsed.IpHeaderLength, zeroIpId: false, 1);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(parsed.L4Offset + 4, 2), (ushort)(8 + payload.Length));

        if (ttlOverride is { } ttl)
            SetPacketTtl(pkt, parsed.IsIPv6, ttl);

        PacketParser.ComputeChecksums(pkt);
        return pkt;
    }

    private static void PatchIpLengthAndId(Span<byte> pkt, bool isIpv6, int ipHdrLen, bool zeroIpId, ushort idDelta)
    {
        if (!isIpv6)
        {
            BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(2, 2), (ushort)pkt.Length);
            if (zeroIpId)
            {
                pkt[4] = 0;
                pkt[5] = 0;
            }
            else
            {
                ushort id = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(4, 2));
                BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(4, 2), unchecked((ushort)(id + idDelta)));
            }
        }
        else
        {
            BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(4, 2), (ushort)(pkt.Length - 40));
        }

        _ = ipHdrLen;
    }

    private static void SetPacketTtl(Span<byte> pkt, bool isIpv6, byte ttl)
    {
        if (!isIpv6)
            pkt[8] = ttl;
        else
            pkt[7] = ttl;
    }

    /// <summary>Вычисляет AutoTTL по TTL входящего SYN-ACK от сервера (оценка числа хопов - 2).</summary>
    public static byte ComputeAutoTtl(byte? serverTtl, byte fallbackTtl = 4)
    {
        if (serverTtl is not { } ttl || ttl == 0)
            return Math.Clamp(fallbackTtl, (byte)2, (byte)10);

        int initialTtl = ttl <= 64 ? 64 : (ttl <= 128 ? 128 : 255);
        int hops = Math.Max(1, initialTtl - ttl);
        return (byte)Math.Clamp(hops - 2, 2, 10);
    }
}
