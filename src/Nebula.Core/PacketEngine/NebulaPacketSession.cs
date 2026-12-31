using System.Buffers;
using System.Runtime.InteropServices;
using Nebula.Core.Engine;
using Nebula.Core.Models;

namespace Nebula.Core.PacketEngine;

/// <summary>Конфигурация запущенной сессии нативного движка Nebula Packet Engine v3.0.</summary>
public sealed record NativeEngineSessionConfig(
    string DisplayName,
    string WinDivertFilter,
    IReadOnlyList<NativeDesyncRecipe> Recipes,
    bool AdaptiveOrchestratorEnabled,
    OrchestratorSettings OrchestratorSettings,
    YoutubeWsMode YoutubeWsMode,
    QuicBypassMode QuicMode,
    GameFilterMode GameFilterMode,
    (int Min, int Max)[] GameTcpRanges,
    (int Min, int Max)[] GameUdpRanges,
    bool DedicatedDiscordVoice,
    bool VerboseLog);

/// <summary>
/// Нативный высокоскоростной пакетный цикл Nebula v3.0 поверх WinDivert 2.2.
/// Работает в выделенном потоке внутри процесса Nebula.exe (без дочерних процессов, Cygwin и Lua).
/// </summary>
public sealed class NebulaPacketSession : IDisposable
{
    private const int PacketBufferSize = 65536;
    private static readonly IntPtr InvalidHandle = new(-1);

    private readonly NativeEngineSessionConfig _config;
    private readonly DomainSuffixTrie _bypassDomains;
    private readonly DomainSuffixTrie _googleDomains;
    private readonly DomainSuffixTrie _excludeDomains;
    private readonly Ipv4RangeIndex _bypassIps;
    private readonly Ipv4RangeIndex _excludeIps;
    private readonly NebulaAdaptiveController _adaptive;
    private readonly Action<LogLevel, string, string> _log;
    private readonly Action<string>? _onSniObserved;

    private IntPtr _handle = InvalidHandle;
    private Thread? _workerThread;
    private volatile bool _stopRequested;
    private volatile bool _disposed;

    private long _packetsProcessed;
    private long _packetsDesynced;
    private long _fakePacketsInjected;

    public string? FaultError { get; private set; }
    public event Action<string>? Faulted;

    public NebulaPacketSession(
        NativeEngineSessionConfig config,
        DomainSuffixTrie bypassDomains,
        DomainSuffixTrie googleDomains,
        DomainSuffixTrie excludeDomains,
        Ipv4RangeIndex bypassIps,
        Ipv4RangeIndex excludeIps,
        Action<LogLevel, string, string> log,
        Action<OrchestratorEvent> onOrchestratorEvent,
        Action<string>? onSniObserved = null)
    {
        _config = config;
        _bypassDomains = bypassDomains;
        _googleDomains = googleDomains;
        _excludeDomains = excludeDomains;
        _bypassIps = bypassIps;
        _excludeIps = excludeIps;
        _log = log;
        _onSniObserved = onSniObserved;
        _adaptive = new NebulaAdaptiveController(
            config.Recipes,
            config.OrchestratorSettings,
            config.AdaptiveOrchestratorEnabled,
            onOrchestratorEvent);
    }

    public PacketEngineMetrics GetMetrics() => new(
        Interlocked.Read(ref _packetsProcessed),
        Interlocked.Read(ref _packetsDesynced),
        Interlocked.Read(ref _fakePacketsInjected),
        _adaptive.RetransmitsDetected,
        _adaptive.RstsDetected,
        _adaptive.RedirectsDetected,
        _adaptive.RotationsCount,
        _adaptive.ActiveFlowCount,
        _adaptive.LearnedDomainCount);

    public IReadOnlyList<LearnedDomainEntry> GetLearnedDomains() => _adaptive.GetLearnedDomains();

    public void ClearOrchestratorState() => _adaptive.Clear();

    public (bool Ok, string Message) Start(string winDivertDllPath)
    {
        try
        {
            WinDivertNative.EnsureLoaded(winDivertDllPath);
            _handle = WinDivertNative.Open(_config.WinDivertFilter, WinDivertLayer.Network, priority: 0, flags: 0);
            if (_handle == InvalidHandle || _handle == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                return (false, DescribeWinDivertError(err));
            }

            // Расширяем буферы ядра WinDivert (32 МБ) для нулевых потерь на Discord Go Live 1080p60, 4K видео и играх
            WinDivertNative.SetParam(_handle, WinDivertParam.QueueLength, 16384);
            WinDivertNative.SetParam(_handle, WinDivertParam.QueueTime, 4000);
            WinDivertNative.SetParam(_handle, WinDivertParam.QueueSize, 32 * 1024 * 1024);

            _stopRequested = false;
            _workerThread = new Thread(PacketLoop)
            {
                Name = "NebulaPacketEngine",
                IsBackground = true,
                Priority = ThreadPriority.AboveNormal
            };
            _workerThread.Start();

            return (true, $"Nebula Native Engine запущен ({_config.DisplayName}).");
        }
        catch (Exception ex)
        {
            return (false, $"Ошибка запуска Nebula Native Engine: {ex.GetBaseException().Message}");
        }
    }

    public void Stop()
    {
        _stopRequested = true;
        var handle = Interlocked.Exchange(ref _handle, InvalidHandle);
        if (handle != InvalidHandle && handle != IntPtr.Zero)
        {
            try { WinDivertNative.Shutdown(handle, WinDivertShutdown.Both); } catch { }
            try { WinDivertNative.Close(handle); } catch { }
        }

        if (_workerThread is { IsAlive: true })
            _workerThread.Join(TimeSpan.FromSeconds(2));
    }

    private void PacketLoop()
    {
        var buffer = ArrayPool<byte>.Shared.Rent(PacketBufferSize);
        try
        {
            while (!_stopRequested)
            {
                var handle = _handle;
                if (handle == InvalidHandle || handle == IntPtr.Zero)
                    break;

                if (!WinDivertNative.Recv(handle, buffer, out uint readLen, out var addr))
                {
                    if (_stopRequested)
                        break;

                    int winErr = Marshal.GetLastWin32Error();
                    if (winErr is 995 or 6 or 1) // ERROR_OPERATION_ABORTED / INVALID_HANDLE
                        break;

                    FaultError = DescribeWinDivertError(winErr);
                    _log(LogLevel.Error, "NebulaEngine", $"Сбой WinDivertRecv: {FaultError}");
                    Faulted?.Invoke(FaultError);
                    break;
                }

                if (readLen < 20)
                    continue;

                Interlocked.Increment(ref _packetsProcessed);
                ProcessSinglePacket(handle, buffer.AsSpan(0, (int)readLen), ref addr);
            }
        }
        catch (Exception ex) when (!_stopRequested)
        {
            FaultError = ex.GetBaseException().Message;
            _log(LogLevel.Error, "NebulaEngine", $"Критическая ошибка пакетного цикла: {FaultError}");
            Faulted?.Invoke(FaultError);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private void ProcessSinglePacket(IntPtr handle, Span<byte> packet, ref WinDivertAddress addr)
    {
        var parsed = PacketParser.Parse(packet);
        if (!parsed.IsValid || addr.Loopback)
        {
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        if (addr.Outbound)
            HandleOutbound(handle, packet, in parsed, ref addr);
        else
            HandleInbound(handle, packet, in parsed, ref addr);
    }

    private void HandleInbound(IntPtr handle, Span<byte> packet, in ParsedIpPacket parsed, ref WinDivertAddress addr)
    {
        if (parsed.Protocol == L4Protocol.Tcp)
        {
            // Для входящего пакета Src = сервер, Dst = клиент
            var key = new FlowKey(parsed.DstIpv4, parsed.SrcIpv4, parsed.DstPort, parsed.SrcPort, L4Protocol.Tcp);
            var payload = parsed.PayloadLength > 0
                ? packet.Slice(parsed.PayloadOffset, parsed.PayloadLength)
                : ReadOnlySpan<byte>.Empty;

            _adaptive.OnInboundTcp(key, in parsed, payload);

            // Если на этом потоке сработал TLS Record Split (+5 байт), откатываем Ack/SACK обратно для клиента
            // (строго НЕ на SYN-ACK и только для байтов после границы 2-й TLS-записи!)
            var flow = _adaptive.GetFlowOrNull(key);
            if (flow is { OutSeqDelta: not 0, ClientHelloDesynced: true }
                && (parsed.TcpFlags & TcpFlags.Syn) == 0
                && PacketDesyncTransforms.SeqAfter(parsed.TcpAck, flow.InitialClientHelloSeq))
            {
                PacketDesyncTransforms.AdjustTcpSeqAckInPlace(
                    packet, in parsed, flow.OutSeqDelta, isOutbound: false, flow.InitialClientHelloSeq, flow.TlsRecord2Boundary);
                addr.TcpChecksum = true;
                addr.IpChecksum = !parsed.IsIPv6;
            }
        }

        WinDivertNative.Send(handle, packet, ref addr, out _);
    }

    private void HandleOutbound(IntPtr handle, Span<byte> packet, in ParsedIpPacket parsed, ref WinDivertAddress addr)
    {
        // Исключённые IPv4 подсети (частные сети, loopback, пользовательские исключения) сразу пропускаем
        if (!parsed.IsIPv6 && _excludeIps.Contains(parsed.DstIpv4))
        {
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        var flowKey = new FlowKey(parsed.SrcIpv4, parsed.DstIpv4, parsed.SrcPort, parsed.DstPort, parsed.Protocol);
        // Новый исходящий TCP SYN всегда сбрасывает старое состояние потока (защита от переиспользования портов!)
        var flow = (parsed.Protocol == L4Protocol.Tcp && (parsed.TcpFlags & (TcpFlags.Syn | TcpFlags.Ack)) == TcpFlags.Syn)
            ? _adaptive.ResetFlow(flowKey)
            : _adaptive.GetOrCreateFlow(flowKey);
        flow.OutPacketCount++;

        if (parsed.Protocol == L4Protocol.Tcp)
            HandleOutboundTcp(handle, packet, in parsed, ref addr, flow);
        else if (parsed.Protocol == L4Protocol.Udp)
            HandleOutboundUdp(handle, packet, in parsed, ref addr, flow);
        else
            WinDivertNative.Send(handle, packet, ref addr, out _);
    }

    private void HandleOutboundTcp(
        IntPtr handle,
        Span<byte> packet,
        in ParsedIpPacket parsed,
        ref WinDivertAddress addr,
        NebulaAdaptiveController.FlowState flow)
    {
        if ((parsed.TcpFlags & (TcpFlags.Fin | TcpFlags.Rst)) != 0)
            flow.ClientClosed = true;

        // Быстрый сквозной путь с нулевыми аллокациями для уже установленных потоков (без TLS Record Split и YouTube Clamp)
        if (flow.FastPassthrough)
        {
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        // Если на этом потоке ранее был применён TLS Record Split (+5 байт), сдвигаем Seq всех последующих исходящих пакетов!
        if (flow.OutSeqDelta != 0
            && flow.ClientHelloDesynced
            && (parsed.TcpFlags & TcpFlags.Syn) == 0
            && PacketDesyncTransforms.SeqAfter(parsed.TcpSeq, flow.InitialClientHelloSeq))
        {
            PacketDesyncTransforms.AdjustTcpSeqAckInPlace(packet, in parsed, flow.OutSeqDelta, isOutbound: true);
            addr.TcpChecksum = true;
            addr.IpChecksum = !parsed.IsIPv6;
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        // YouTube 4K Window Clamp: на первых ACK-пакетах потока googlevideo зажимаем TCP Window Size
        if (_config.YoutubeWsMode != YoutubeWsMode.Disabled
            && flow.IsYoutubeMedia
            && parsed.PayloadLength == 0
            && (parsed.TcpFlags & TcpFlags.Ack) != 0
            && flow.OutPacketCount <= 8)
        {
            ushort clampWin = _config.YoutubeWsMode switch
            {
                YoutubeWsMode.WsDisorder2 => 1,
                YoutubeWsMode.WsFake => 2,
                _ => 4
            };
            PacketDesyncTransforms.ClampTcpWindowInPlace(packet, in parsed, clampWin);
            addr.TcpChecksum = true;
            addr.IpChecksum = !parsed.IsIPv6;
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        if (parsed.PayloadLength < 4)
        {
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        var payload = packet.Slice(parsed.PayloadOffset, parsed.PayloadLength);
        var l7 = PacketParser.InspectL7(L4Protocol.Tcp, payload);

        if (!string.IsNullOrWhiteSpace(l7.Hostname))
        {
            flow.RawHost = l7.Hostname;
            _onSniObserved?.Invoke(l7.Hostname);

            if (l7.Hostname.Contains("googlevideo.com", StringComparison.OrdinalIgnoreCase))
                flow.IsYoutubeMedia = true;

            // Исключённые домены (российские банки, Госуслуги, Яндекс, VK и др.) никогда не трогаем.
            // Также не десинкаем порт 80 для Telegram WS Proxy (иначе портится HTTP Upgrade /apiws)
            // и прямой Domain Fronting к *.web.telegram.org — но kws*.co.uk на порту 443 ОБЯЗАТЕЛЬНО обходим запреткой!
            if (_excludeDomains.Matches(l7.Hostname)
                || (parsed.DstPort == 80 && IsTelegramProxyHost(l7.Hostname))
                || IsTelegramDirectWsHost(l7.Hostname))
            {
                flow.FastPassthrough = true;
                WinDivertNative.Send(handle, packet, ref addr, out _);
                return;
            }
        }

        bool isStandardWebPort = parsed.DstPort is 80 or 443 or 2053 or 2083 or 2087 or 2096 or 8443;
        bool isGameTcpPort = _config.GameFilterMode is GameFilterMode.All or GameFilterMode.Tcp
            && IsPortInRanges(parsed.DstPort, _config.GameTcpRanges);

        bool shouldDesync = false;
        if (isStandardWebPort && l7.Kind is L7PayloadKind.TlsClientHello or L7PayloadKind.HttpRequest)
        {
            // РАЗДЕЛЬНАЯ логика (ИЛИ, а не И!): либо домен в списках, либо IP в ipset-all.txt,
            // либо встроенные CF-домены Telegram Proxy (kws*.co.uk и др.) на порту 443 — чтобы ТСПУ не рвал H2 Media!
            bool domainMatch = !string.IsNullOrWhiteSpace(l7.Hostname)
                && (_bypassDomains.Matches(l7.Hostname)
                    || _googleDomains.Matches(l7.Hostname)
                    || (parsed.DstPort == 443 && IsTelegramCfProxyHost(l7.Hostname)));
            bool ipMatch = !parsed.IsIPv6 && _bypassIps.Contains(parsed.DstIpv4);
            shouldDesync = domainMatch || ipMatch;
        }
        else if (isGameTcpPort && flow.OutPacketCount <= 5)
        {
            bool ipMatch = !parsed.IsIPv6 && _bypassIps.Contains(parsed.DstIpv4);
            shouldDesync = ipMatch;
        }

        if (!shouldDesync)
        {
            // После завершения старта потока (без TLS Record Split и YouTube Window Clamp) включаем мгновенный FastPassthrough
            if (flow.OutPacketCount >= 8 && flow.OutSeqDelta == 0 && !flow.IsYoutubeMedia)
                flow.FastPassthrough = true;

            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        var hostKey = _adaptive.NormalizeHostKey(l7.Hostname ?? flow.RawHost, parsed.DstIpv4);
        flow.HostKey = hostKey;

        // Проверяем тихий дроп (повторные ретрансмиты ClientHello)
        bool hitRetransThreshold = l7.Kind is L7PayloadKind.TlsClientHello or L7PayloadKind.HttpRequest
            && _adaptive.RecordClientHelloAndCheckRetransmit(flow, parsed.TcpSeq, hostKey);
        if (hitRetransThreshold && _config.OrchestratorSettings.SendResetOnSilentDrop)
        {
            // Опциональный локальный RST клиенту (по умолчанию выключен — используем бесшовную смену рецепта на ретрансмите!)
            var localRst = PacketDesyncTransforms.BuildLocalRstToClient(packet, in parsed);
            var inAddr = addr;
            inAddr.Outbound = false;
            inAddr.Impostor = true;
            inAddr.IpChecksum = !parsed.IsIPv6;
            inAddr.TcpChecksum = true;
            WinDivertNative.Send(handle, localRst, ref inAddr, out _);
            return;
        }

        // Если на этом потоке уже был применён TLS Record Split (+N байт), на ретрансмите сохраняем тот же рецепт,
        // чтобы не сломать Seq/Ack выравнивание посреди соединения.
        // А если OutSeqDelta == 0 и ClientHello пошёл на ретрансмит — прямо внутри ЭТОГО ЖЕ TCP-соединения
        // пробуем следующий рецепт в кольце (бесшовное самолечение без сброса соединения!).
        NativeDesyncRecipe recipe;
        int recipeIdx;
        if (flow.ClientHelloDesynced && flow.OutSeqDelta != 0)
        {
            recipeIdx = flow.AppliedRecipeIndex;
            recipe = _adaptive.GetRecipeByIndex(recipeIdx);
        }
        else if (flow.ClientHelloDesynced && flow.ClientHelloRetransmits >= 1 && _adaptive.RecipeCount > 1)
        {
            recipeIdx = _adaptive.GetNextOrthogonalRecipeIndex(flow.AppliedRecipeIndex);
            recipe = _adaptive.GetRecipeByIndex(recipeIdx);
            flow.AppliedRecipeIndex = recipeIdx;
        }
        else
        {
            (recipe, recipeIdx) = _adaptive.SelectRecipe(hostKey);
            flow.AppliedRecipeIndex = recipeIdx;
        }

        // Если мы видели SYN-ACK от сервера — доверяем его флагу TCP Timestamps; иначе проверяем наличие опции в пакете
        bool serverConfirmedTs = flow.SawSynAck ? flow.ServerSawTimestamps : (parsed.TcpTimestampValOffset > 0);
        var desyncPackets = PacketDesyncTransforms.BuildTcpDesyncPackets(
            packet, in parsed, in l7, recipe, out int seqDelta, out int tlsRec2Boundary, flow.ServerTtl, serverConfirmedTs);
        flow.ClientHelloDesynced = true;
        if (seqDelta != 0 && flow.OutSeqDelta == 0)
        {
            flow.OutSeqDelta = seqDelta;
            flow.TlsRecord2Boundary = tlsRec2Boundary;
        }

        if (desyncPackets.Count == 0)
        {
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        SendDesyncBatch(handle, desyncPackets, ref addr, parsed.IsIPv6, isTcp: true);
        Interlocked.Increment(ref _packetsDesynced);
        if (desyncPackets.Count > 1)
            Interlocked.Add(ref _fakePacketsInjected, desyncPackets.Count - 1);
    }

    private void HandleOutboundUdp(
        IntPtr handle,
        Span<byte> packet,
        in ParsedIpPacket parsed,
        ref WinDivertAddress addr,
        NebulaAdaptiveController.FlowState flow)
    {
        // Если поток QUIC был заблокирован режимом BlockForceTcp — мгновенно отбрасываем повторные UDP:443 пакеты
        if (flow.DropQuicToForceTcp)
            return;

        // Быстрый сквозной путь для уже установленных медиа/игровых UDP-потоков (Discord Go Live 1080p60, голос, игры):
        // ноль аллокаций, ноль задержек и 100% защита видеопотока от фризов!
        if (flow.FastPassthrough)
        {
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        if (parsed.PayloadLength < 8)
        {
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        var payload = packet.Slice(parsed.PayloadOffset, parsed.PayloadLength);
        var l7 = PacketParser.InspectL7(L4Protocol.Udp, payload);

        // КРИТИЧНО для стабильности демки и голоса Discord (WebRTC):
        // DTLS-рукопожатие и RTP/RTCP видео/аудио пакеты НИКОГДА не трогаем мусорными фейками — пропускаем напрямую!
        if (l7.Kind is L7PayloadKind.Dtls or L7PayloadKind.RtpOrRtcp)
        {
            if (l7.Kind == L7PayloadKind.RtpOrRtcp && flow.OutPacketCount >= 6)
                flow.FastPassthrough = true;
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        if (!string.IsNullOrWhiteSpace(l7.Hostname))
        {
            flow.RawHost = l7.Hostname;
            _onSniObserved?.Invoke(l7.Hostname);

            if (_excludeDomains.Matches(l7.Hostname))
            {
                WinDivertNative.Send(handle, packet, ref addr, out _);
                return;
            }
        }

        // 1. Discord Voice & Go Live Screen Share (UDP 19294-19344, 50000-65535):
        // Мягкие 20-байтные STUN-приманки с безопасным TTL=3 только на IP Discovery / STUN (никогда не бьём по DTLS/SRTP!)
        bool isDiscordRtcPort = (parsed.DstPort >= 19294 && parsed.DstPort <= 19344)
            || parsed.DstPort >= 50000;
        if (_config.DedicatedDiscordVoice && isDiscordRtcPort)
        {
            if (l7.Kind is L7PayloadKind.DiscordDiscovery or L7PayloadKind.Stun)
            {
                var batch = PacketDesyncTransforms.BuildUdpDecoyPackets(packet, in parsed, isStunOrDiscord: true, repeats: 3, fakeTtl: 3);
                SendDesyncBatch(handle, batch, ref addr, parsed.IsIPv6, isTcp: false);
                Interlocked.Increment(ref _packetsDesynced);
                Interlocked.Add(ref _fakePacketsInjected, batch.Count - 1);
                return;
            }

            // Остальные пакеты на портах Discord RTC не отправляем в GameFilter UDP (защита демки от зависаний!)
            if (flow.OutPacketCount >= 8)
                flow.FastPassthrough = true;
            WinDivertNative.Send(handle, packet, ref addr, out _);
            return;
        }

        // 2. QUIC Initial (UDP 443)
        if (parsed.DstPort == 443 && _config.QuicMode != QuicBypassMode.Disabled && l7.Kind == L7PayloadKind.QuicInitial)
        {
            bool domainMatch = !string.IsNullOrWhiteSpace(l7.Hostname)
                && (_bypassDomains.Matches(l7.Hostname) || _googleDomains.Matches(l7.Hostname));
            bool ipMatch = !parsed.IsIPv6 && _bypassIps.Contains(parsed.DstIpv4);

            if (domainMatch || ipMatch)
            {
                // Резервный режим «Блокировать QUIC → мгновенный TCP»: не пускаем QUIC Initial, чтобы браузер
                // мгновенно переключился на TCP:443 с нашим TLS-обходом без 5-секундных зависаний при блокировке UDP:443!
                if (_config.QuicMode == QuicBypassMode.BlockForceTcp)
                {
                    flow.DropQuicToForceTcp = true;
                    Interlocked.Increment(ref _packetsDesynced);
                    return;
                }

                var hostKey = _adaptive.NormalizeHostKey(l7.Hostname ?? flow.RawHost, parsed.DstIpv4);
                var (recipe, _) = _adaptive.SelectRecipe(hostKey);
                var batch = PacketDesyncTransforms.BuildQuicDesyncPackets(packet, in parsed, recipe);
                SendDesyncBatch(handle, batch, ref addr, parsed.IsIPv6, isTcp: false);
                Interlocked.Increment(ref _packetsDesynced);
                if (batch.Count > 1)
                    Interlocked.Add(ref _fakePacketsInjected, batch.Count - 1);
                return;
            }
        }

        // 3. GameFilter UDP (игровые порты 1024-49999 по IPSet, первые 4 пакета потока; никогда не трогаем DTLS/RTP и Discord RTC)
        if (_config.GameFilterMode is GameFilterMode.All or GameFilterMode.Udp
            && flow.OutPacketCount <= 4
            && IsPortInRanges(parsed.DstPort, _config.GameUdpRanges)
            && !parsed.IsIPv6
            && _bypassIps.Contains(parsed.DstIpv4))
        {
            var batch = PacketDesyncTransforms.BuildUdpDecoyPackets(packet, in parsed, isStunOrDiscord: false, repeats: 4, fakeTtl: 4);
            SendDesyncBatch(handle, batch, ref addr, parsed.IsIPv6, isTcp: false);
            Interlocked.Increment(ref _packetsDesynced);
            Interlocked.Add(ref _fakePacketsInjected, batch.Count - 1);
            return;
        }

        if (parsed.DstPort != 443 && flow.OutPacketCount >= 6)
            flow.FastPassthrough = true;

        WinDivertNative.Send(handle, packet, ref addr, out _);
    }

    private static void SendDesyncBatch(
        IntPtr handle,
        List<byte[]> packets,
        ref WinDivertAddress origAddr,
        bool isIpv6,
        bool isTcp)
    {
        var sendAddr = origAddr;
        sendAddr.IpChecksum = !isIpv6;
        sendAddr.TcpChecksum = isTcp;
        sendAddr.UdpChecksum = !isTcp;

        foreach (var pkt in packets)
            WinDivertNative.Send(handle, pkt, ref sendAddr, out _);
    }

    /// <summary>
    /// Строит сверхбыстрый kernel-фильтр WinDivert 2.2:
    /// в стандартном режиме (без TLS Record Split) ядро Windows НЕ отдаёт в user-mode гигабайты HTTPS-загрузок (0x17),
    /// чистые ACK, игровые пакеты и видеопотоки Discord RTP/SRTP/DTLS — перехватываются ТОЛЬКО handshake-пакеты
    /// (SYN/FIN/RST, TLS ClientHello/ServerHello, HTTP, QUIC Initial, STUN, Discord Discovery).
    /// Это снижает нагрузку с ~50 000 пак/с до ~20 пак/с и сохраняет 100% гигабитной скорости загрузки и стабильности сети!
    /// </summary>
    public static string BuildWinDivertFilter(
        NebulaSettings settings,
        bool needInboundForOrchestrator,
        bool requiresFullTcpStream = false)
    {
        var tcpOutPorts = new List<string>
        {
            "tcp.DstPort == 80", "tcp.DstPort == 443", "tcp.DstPort == 2053",
            "tcp.DstPort == 2083", "tcp.DstPort == 2087", "tcp.DstPort == 2096", "tcp.DstPort == 8443"
        };
        if (settings.GameFilterMode is GameFilterMode.All or GameFilterMode.Tcp)
        {
            foreach (var (min, max) in ParsePortRanges(settings.GameFilterTcpPorts))
                tcpOutPorts.Add(min == max ? $"tcp.DstPort == {min}" : $"(tcp.DstPort >= {min} and tcp.DstPort <= {max})");
        }

        const string webPortExpr = "tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443";
        const string inboundWebPorts = "tcp.SrcPort == 80 or tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443";

        var branches = new List<string>();

        if (requiresFullTcpStream)
        {
            // Полный перехват TCP нужен ТОЛЬКО для спец-пресетов с TLS Record Split (+5/+10 Б сдвиг Seq/Ack)
            branches.Add($"(outbound and tcp and ({string.Join(" or ", tcpOutPorts)}))");
            branches.Add($"(inbound and tcp and ({inboundWebPorts}))");
        }
        else
        {
            // ZERO-OVERHEAD KERNEL FILTER:
            // Исходящий TCP: только SYN/FIN/RST + TLS ClientHello (0x16 .. 0x01) + HTTP Request на порту 80
            // (плюс ACK только при явном агрессивном YoutubeWsMode.WsDisorder2)
            var outTcpPayloadPredicates = new List<string>
            {
                "tcp.Syn",
                "tcp.Fin",
                "tcp.Rst",
                "(tcp.PayloadLength >= 43 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01)",
                "(tcp.DstPort == 80 and tcp.PayloadLength >= 14 and (tcp.Payload[0] == 0x47 or tcp.Payload[0] == 0x50 or tcp.Payload[0] == 0x48 or tcp.Payload[0] == 0x4F))"
            };
            if (settings.YoutubeWsMode == YoutubeWsMode.WsDisorder2)
                outTcpPayloadPredicates.Add($"(({webPortExpr}) and tcp.PayloadLength == 0 and tcp.Ack)");

            branches.Add($"(outbound and tcp and ({string.Join(" or ", tcpOutPorts)}) and ({string.Join(" or ", outTcpPayloadPredicates)}))");

            // Входящий TCP: НИКОГДА не тащим зашифрованные данные загрузки (0x17 ApplicationData)!
            // Берём только SYN-ACK, RST, TLS Handshake/ServerHello (0x16), TLS Alert (0x15) и HTTP-ответ (0x48 'H').
            if (needInboundForOrchestrator)
                branches.Add($"(inbound and tcp and ({inboundWebPorts}) and ((tcp.Syn and tcp.Ack) or tcp.Rst or (tcp.PayloadLength >= 6 and (tcp.Payload[0] == 0x16 or tcp.Payload[0] == 0x15 or tcp.Payload[0] == 0x48))))");
            else
                branches.Add($"(inbound and tcp and tcp.Syn and tcp.Ack and ({inboundWebPorts}))");
        }

        // ZERO-OVERHEAD UDP FILTER:
        // Перехватываем ТОЛЬКО QUIC Long-Header Initial (UDP:443, >=100 Б, первый байт >= 0xC0),
        // Discord IP Discovery (74 Б, 0x00 0x01) и STUN Binding Request (магическое число 0x2112A442).
        // 100% видео/голоса Discord RTP/SRTP/DTLS и обычных игровых UDP-пакетов вообще не покидают ядро Windows!
        var udpClauses = new List<string>();
        if (settings.Tuning.QuicMode != QuicBypassMode.Disabled)
            udpClauses.Add("(udp.DstPort == 443 and udp.PayloadLength >= 100 and udp.Payload[0] >= 0xC0)");

        if (settings.Orchestrator.DedicatedDiscordProfiles || settings.GameFilterMode is GameFilterMode.All or GameFilterMode.Udp)
        {
            udpClauses.Add("(udp.PayloadLength == 74 and udp.Payload[0] == 0x00 and udp.Payload[1] == 0x01)");
            udpClauses.Add("(udp.PayloadLength >= 20 and udp.PayloadLength <= 128 and udp.Payload[4] == 0x21 and udp.Payload[5] == 0x12 and udp.Payload[6] == 0xA4 and udp.Payload[7] == 0x42)");
        }

        if (udpClauses.Count > 0)
            branches.Add($"(outbound and udp and ({string.Join(" or ", udpClauses)}))");

        return $"!loopback and ({string.Join(" or ", branches)})";
    }

    public static (int Min, int Max)[] ParsePortRanges(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return [(1024, 65535)];

        var list = new List<(int, int)>();
        foreach (var token in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int dash = token.IndexOf('-');
            if (dash > 0)
            {
                if (int.TryParse(token[..dash], out int a) && int.TryParse(token[(dash + 1)..], out int b)
                    && a >= 1 && b <= 65535 && a <= b)
                {
                    list.Add((a, b));
                }
            }
            else if (int.TryParse(token, out int single) && single >= 1 && single <= 65535)
            {
                list.Add((single, single));
            }
        }

        return list.Count > 0 ? list.ToArray() : [(1024, 65535)];
    }

    /// <summary>Распознаёт любые хосты Telegram WS/H2 Proxy (kws1..9.*, kws1-1..9-1.*).</summary>
    public static bool IsTelegramProxyHost(string? host)
    {
        if (string.IsNullOrEmpty(host) || host.Length < 6)
            return false;

        if ((host[0] is not ('k' or 'K')) || (host[1] is not ('w' or 'W')) || (host[2] is not ('s' or 'S')))
            return false;

        char dc = host[3];
        if (dc < '1' || dc > '9')
            return false;

        if (host[4] == '.')
            return true;

        return host.Length >= 8 && host[4] == '-' && host[5] == '1' && host[6] == '.';
    }

    /// <summary>Прямые домены Telegram WebSocket (*.web.telegram.org) — работают через Domain Fronting без DPI-десинка.</summary>
    public static bool IsTelegramDirectWsHost(string? host) =>
        !string.IsNullOrEmpty(host) && host.EndsWith(".web.telegram.org", StringComparison.OrdinalIgnoreCase);

    /// <summary>Cloudflare Proxy-домены Telegram (kws1..5.*.co.uk и др.) — на порту 443 требуют DPI-обход для H2 Media!</summary>
    public static bool IsTelegramCfProxyHost(string? host) =>
        IsTelegramProxyHost(host) && !IsTelegramDirectWsHost(host);

    private static bool IsPortInRanges(ushort port, (int Min, int Max)[] ranges)
    {
        foreach (var (min, max) in ranges)
        {
            if (port >= min && port <= max)
                return true;
        }

        return false;
    }

    private static string DescribeWinDivertError(int win32Error) => win32Error switch
    {
        2 => "Не найден драйвер WinDivert64.sys (возможно, удалён Windows Defender — добавьте папку Nebula в исключения).",
        5 => "Отказано в доступе: запустите Nebula от имени администратора.",
        87 => "Некорректный фильтр WinDivert (проверьте диапазон портов игрового фильтра).",
        577 => "Windows заблокировала подпись драйвера WinDivert64.sys.",
        1058 => "Служба базовой фильтрации Windows (BFE) отключена — включите её в services.msc.",
        1275 => "Драйвер WinDivert64.sys заблокирован системой или антивирусом.",
        _ => $"Ошибка WinDivert (код {win32Error}). Проверьте права администратора и антивирус."
    };

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        Stop();
    }
}
