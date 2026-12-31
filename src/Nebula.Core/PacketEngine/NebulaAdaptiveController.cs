using System.Collections.Concurrent;
using Nebula.Core.Engine;
using Nebula.Core.Models;

namespace Nebula.Core.PacketEngine;

/// <summary>Живые метрики нативного пакетного движка Nebula v3.0.</summary>
public readonly record struct PacketEngineMetrics(
    long PacketsProcessed,
    long PacketsDesynced,
    long FakePacketsInjected,
    long RetransmitsDetected,
    long RstsDetected,
    long RedirectsDetected,
    long RotationsCount,
    int ActiveFlows,
    int LearnedDomainsCount);

/// <summary>
/// Ключ активного сетевого соединения (5-tuple, нормализованный в направлении клиент → сервер).
/// </summary>
public readonly record struct FlowKey(uint ClientIp, uint ServerIp, ushort ClientPort, ushort ServerPort, L4Protocol Protocol);

/// <summary>
/// Встроенный C# Адаптивный Оркестратор Nebula v3.0 (работает прямо в памяти без Lua и stdout-парсинга):
/// - Группирует 42 крупных CDN-семейства (YouTube, Discord, SoundCloud, Roblox, Cloudflare, Fastly, Twitch и др.);
/// - Ведёт адаптивный рейтинг (score) рецептов на каждое семейство доменов;
/// - Детектирует сбои ТСПУ (входящий RST, HTTP-редирект провайдера, ретрансмиты ClientHello, тихий UDP-дроп);
/// - Закрепляет рабочий рецепт (LOCK) при получении данных от сервера и мгновенно переключает (ROTATE) при сбое.
/// </summary>
public sealed class NebulaAdaptiveController
{
    private const int MaxTrackedFlows = 16384;

    private static readonly string[] CdnFamilies =
    [
        "googlevideo.com", "ytimg.com", "ggpht.com", "youtube.com", "youtubei.googleapis.com",
        "discord.com", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com",
        "cloudflare.com", "cloudflare.net", "cdnjs.cloudflare.com", "r2.cloudflarestorage.com", "r2.dev",
        "cloudfront.net", "fastly.net", "akamaized.net", "edgesuite.net",
        "ttvnw.net", "jtvnw.net", "twitch.tv",
        "steamstatic.com", "steamcontent.com", "steampowered.com", "steamcommunity.com",
        "rbxcdn.com", "roblox.com", "rbxtrk.com", "rbxinfra.net",
        "vrchat.com", "vrchat.cloud", "epicgames.com", "riotgames.com", "xboxlive.com", "playstation.net",
        "cdninstagram.com", "instagram.com", "twimg.com", "x.com",
        "spotify.com", "scdn.co", "spotifycdn.com",
        "soundcloud.com", "sndcdn.com", "soundcloud.cloud",
        "oaiusercontent.com", "oaistatic.com", "openai.com", "chatgpt.com", "claude.ai", "anthropic.com",
        "githubusercontent.com", "github.com", "githubassets.com",
        "reddit.com", "redd.it", "redditmedia.com", "vimeocdn.com", "telegram.org",
        "tiktokcdn.com", "tiktokcdn-eu.com", "tiktokcdn-us.com", "byteoversea.com",
        "figma.com", "notion.so", "canva.com", "miro.com",
        "nexusmods.com", "curseforge.com", "modrinth.com", "supercell.com", "faceit.com",
        "docker.io", "jetbrains.com", "nvidia.com", "intel.com", "bandcamp.com", "archive.org"
    ];

    private sealed class HostRecord
    {
        public int CurrentIndex;
        public int[] Scores;
        public int FailureCount;
        public DateTimeOffset WindowStart;
        public bool IsLocked;
        public DateTimeOffset UpdatedAt;

        public HostRecord(int recipeCount)
        {
            Scores = new int[recipeCount];
            WindowStart = DateTimeOffset.UtcNow;
            UpdatedAt = DateTimeOffset.UtcNow;
        }
    }

    public sealed class FlowState
    {
        public string? HostKey;
        public string? RawHost;
        public bool IsYoutubeMedia;
        public bool FastPassthrough;
        public bool DropQuicToForceTcp;
        public bool SawSynAck;
        public bool ServerSawTimestamps;
        public bool ClientClosed;
        public bool SawServerHello;
        public bool SawServerAppData;
        public bool ClientHelloDesynced;
        public byte? ServerTtl;
        public int OutPacketCount;
        public uint InitialClientHelloSeq;
        public int TlsRecord2Boundary;
        public int ClientHelloRetransmits;
        public long ServerPayloadBytes;
        public bool OutcomeRecorded;
        public int AppliedRecipeIndex;
        public int OutSeqDelta;
        public long LastActivityTickMs;
    }

    private readonly IReadOnlyList<NativeDesyncRecipe> _recipes;
    private readonly bool _adaptiveEnabled;
    private readonly bool _cdnGrouping;
    private readonly int _failsThreshold;
    private readonly TimeSpan _window;
    private readonly int _retransThreshold;
    private readonly Action<OrchestratorEvent> _emitEvent;

    private readonly ConcurrentDictionary<string, HostRecord> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<FlowKey, FlowState> _flows = new();
    private readonly int[] _globalRecipeScores;
    private readonly object _globalScoreLock = new();

    private long _retransmitsDetected;
    private long _rstsDetected;
    private long _redirectsDetected;
    private long _rotationsCount;
    private long _lastCleanupTickMs;

    public NebulaAdaptiveController(
        IReadOnlyList<NativeDesyncRecipe> recipes,
        OrchestratorSettings settings,
        bool adaptiveEnabled,
        Action<OrchestratorEvent> emitEvent)
    {
        _recipes = recipes.Count > 0 ? recipes : throw new ArgumentException("At least one recipe required.", nameof(recipes));
        _adaptiveEnabled = adaptiveEnabled && recipes.Count > 1;
        _cdnGrouping = settings.EnableSmartCdnGrouping;
        _failsThreshold = Math.Clamp(settings.FailsThreshold, 1, 10);
        _window = TimeSpan.FromSeconds(Math.Clamp(settings.WindowSeconds, 15, 300));
        _retransThreshold = Math.Clamp(settings.RetransThreshold, 1, 6);
        _emitEvent = emitEvent;
        _globalRecipeScores = new int[_recipes.Count];
    }

    private int GetBestGlobalRecipeIndex()
    {
        lock (_globalScoreLock)
        {
            int bestIdx = 0;
            int bestScore = _globalRecipeScores[0];
            for (int i = 1; i < _globalRecipeScores.Length; i++)
            {
                if (_globalRecipeScores[i] > bestScore)
                {
                    bestScore = _globalRecipeScores[i];
                    bestIdx = i;
                }
            }
            return bestIdx;
        }
    }

    private void UpdateGlobalScore(int recipeIndex, int delta)
    {
        lock (_globalScoreLock)
        {
            int idx = Math.Clamp(recipeIndex, 0, _globalRecipeScores.Length - 1);
            _globalRecipeScores[idx] = Math.Clamp(_globalRecipeScores[idx] + delta, -50, 50);
        }
    }

    private int GetGlobalScore(int recipeIndex)
    {
        lock (_globalScoreLock)
            return _globalRecipeScores[Math.Clamp(recipeIndex, 0, _globalRecipeScores.Length - 1)];
    }

    /// <summary>
    /// Выбирает следующий ортогональный рецепт для бесшовного переключения на ретрансмите ClientHello:
    /// предпочитает рецепт с другим способом отравления (PoisonMode) и положительным глобальным рейтингом.
    /// </summary>
    public int GetNextOrthogonalRecipeIndex(int currentIndex)
    {
        if (_recipes.Count <= 1)
            return 0;

        int cur = Math.Clamp(currentIndex, 0, _recipes.Count - 1);
        var curRecipe = _recipes[cur];
        int bestIdx = (cur + 1) % _recipes.Count;
        int bestRank = int.MinValue;

        for (int step = 1; step < _recipes.Count; step++)
        {
            int cand = (cur + step) % _recipes.Count;
            var candRecipe = _recipes[cand];
            int rank = 0;
            if (candRecipe.PoisonMode != curRecipe.PoisonMode)
                rank += 4;
            if (GetGlobalScore(cand) > 0)
                rank += 3;

            if (rank > bestRank)
            {
                bestRank = rank;
                bestIdx = cand;
            }
        }

        return bestIdx;
    }

    public int ActiveFlowCount => _flows.Count;
    public int LearnedDomainCount => _hosts.Count;
    public long RetransmitsDetected => Interlocked.Read(ref _retransmitsDetected);
    public long RstsDetected => Interlocked.Read(ref _rstsDetected);
    public long RedirectsDetected => Interlocked.Read(ref _redirectsDetected);
    public long RotationsCount => Interlocked.Read(ref _rotationsCount);

    public string NormalizeHostKey(string? rawHost, uint fallbackDstIp)
    {
        if (string.IsNullOrWhiteSpace(rawHost))
            return FormatIpv4(fallbackDstIp);

        var lower = rawHost.Trim().TrimEnd('.').ToLowerInvariant();
        if (!_cdnGrouping)
            return lower;

        // Все встроенные CF-домены Telegram Proxy (kws1..5.*.co.uk) объединяем в одну семью,
        // чтобы найденный оркестратором рецепт сразу работал для всех 20 доменов и всех DC1–DC5!
        if (NebulaPacketSession.IsTelegramCfProxyHost(lower))
            return "tg-cf-proxy";

        foreach (var family in CdnFamilies)
        {
            if (lower.Equals(family, StringComparison.Ordinal))
                return family;

            if (lower.Length > family.Length + 1
                && lower.EndsWith(family, StringComparison.Ordinal)
                && lower[lower.Length - family.Length - 1] == '.')
            {
                return family;
            }
        }

        return lower;
    }

    public FlowState? GetFlowOrNull(FlowKey key) =>
        _flows.TryGetValue(key, out var state) ? state : null;

    /// <summary>Сбрасывает состояние потока при новом TCP SYN (защита от переиспользования эфемерных портов).</summary>
    public FlowState ResetFlow(FlowKey key)
    {
        MaybeCleanupStaleFlows();

        var fresh = new FlowState { LastActivityTickMs = Environment.TickCount64 };
        _flows[key] = fresh;
        return fresh;
    }

    public int RecipeCount => _recipes.Count;

    public NativeDesyncRecipe GetRecipeByIndex(int index) =>
        _recipes[Math.Clamp(index, 0, _recipes.Count - 1)];

    public FlowState GetOrCreateFlow(FlowKey key)
    {
        MaybeCleanupStaleFlows();

        long now = Environment.TickCount64;
        var state = _flows.GetOrAdd(key, _ => new FlowState { LastActivityTickMs = now });
        state.LastActivityTickMs = now;
        return state;
    }

    /// <summary>Выбирает текущий активный рецепт для указанного хоста/CDN.</summary>
    public (NativeDesyncRecipe Recipe, int Index) SelectRecipe(string hostKey)
    {
        if (!_adaptiveEnabled)
            return (_recipes[0], 0);

        bool created = false;
        int startIdx = GetBestGlobalRecipeIndex();
        var rec = _hosts.GetOrAdd(hostKey, _ =>
        {
            created = true;
            return new HostRecord(_recipes.Count) { CurrentIndex = startIdx };
        });

        if (created)
            _emitEvent(new OrchestratorEvent(DateTimeOffset.Now, "init", $"{hostKey} → старт с рецепта #{rec.CurrentIndex + 1} ({_recipes[rec.CurrentIndex].Name})", hostKey, rec.CurrentIndex + 1));

        int idx = Math.Clamp(rec.CurrentIndex, 0, _recipes.Count - 1);
        return (_recipes[idx], idx);
    }

    /// <summary>Регистрирует исходящий ClientHello/HTTP и проверяет, не является ли он ретрансмитом (тихий дроп ТСПУ).</summary>
    public bool RecordClientHelloAndCheckRetransmit(FlowState flow, uint tcpSeq, string hostKey)
    {
        if (flow.InitialClientHelloSeq == 0)
        {
            flow.InitialClientHelloSeq = tcpSeq;
            flow.ClientHelloRetransmits = 0;
            return false;
        }

        if (flow.InitialClientHelloSeq == tcpSeq && flow.ServerPayloadBytes == 0)
        {
            flow.ClientHelloRetransmits++;
            if (flow.ClientHelloRetransmits >= _retransThreshold && !flow.OutcomeRecorded)
            {
                flow.OutcomeRecorded = true;
                Interlocked.Increment(ref _retransmitsDetected);
                RecordFailure(hostKey, flow.AppliedRecipeIndex, "тихий дроп (ретрансмиты ClientHello)");
                return true;
            }
        }

        return false;
    }

    /// <summary>Обрабатывает входящий TCP-пакет от сервера (SYN-ACK TTL/TS, TLS ServerHello/Alert, DPI RST, HTTP-редирект).</summary>
    public void OnInboundTcp(FlowKey key, in ParsedIpPacket parsed, ReadOnlySpan<byte> payload)
    {
        if (!_flows.TryGetValue(key, out var flow))
            return;

        flow.LastActivityTickMs = Environment.TickCount64;

        if ((parsed.TcpFlags & (TcpFlags.Syn | TcpFlags.Ack)) == (TcpFlags.Syn | TcpFlags.Ack))
        {
            flow.SawSynAck = true;
            flow.ServerTtl = parsed.Ttl;
            flow.ServerSawTimestamps = parsed.TcpTimestampValOffset > 0;
        }

        if (flow.HostKey is null || flow.OutcomeRecorded)
            return;

        // 1. Входящий RST до завершения TLS-рукопожатия (и не после закрытия сокета клиентом!) -> блокировка ТСПУ
        if ((parsed.TcpFlags & TcpFlags.Rst) != 0)
        {
            if (!flow.ClientClosed && !flow.SawServerHello && flow.ServerPayloadBytes < 2048)
            {
                flow.OutcomeRecorded = true;
                Interlocked.Increment(ref _rstsDetected);
                RecordFailure(flow.HostKey, flow.AppliedRecipeIndex, "DPI TCP RST");
            }
            return;
        }

        if (parsed.PayloadLength > 0)
        {
            // 2. TLS Fatal Alert от сервера до установки сессии -> возможная несовместимость рецепта с сервером
            if (!flow.SawServerAppData && payload.Length >= 7
                && payload[0] == 0x15 && payload[1] == 0x03 && payload[5] == 0x02)
            {
                flow.OutcomeRecorded = true;
                Interlocked.Increment(ref _rstsDetected);
                RecordFailure(flow.HostKey, flow.AppliedRecipeIndex, $"TLS Fatal Alert (0x{payload[6]:X2})");
                return;
            }

            // Детектируем валидный TLS ServerHello (0x16 0x03 .. 0x02) и TLS ApplicationData (0x17 0x03)
            if (payload.Length >= 6 && payload[0] == 0x16 && payload[1] == 0x03 && payload[5] == 0x02)
                flow.SawServerHello = true;
            if (payload.Length >= 5 && payload[0] == 0x17 && payload[1] == 0x03)
                flow.SawServerAppData = true;

            // 3. Входящий HTTP-редирект на страницу-заглушку провайдера (или успешный HTTP-ответ)
            if (parsed.PayloadLength >= 12)
            {
                var l7 = PacketParser.InspectL7(L4Protocol.Tcp, payload);
                if (l7.Kind == L7PayloadKind.HttpResponse)
                {
                    if (l7.HttpStatusCode is 301 or 302 or 307
                        && !string.IsNullOrWhiteSpace(l7.HttpLocation)
                        && !string.IsNullOrWhiteSpace(flow.RawHost)
                        && !l7.HttpLocation.Contains(flow.RawHost, StringComparison.OrdinalIgnoreCase))
                    {
                        flow.OutcomeRecorded = true;
                        Interlocked.Increment(ref _redirectsDetected);
                        RecordFailure(flow.HostKey, flow.AppliedRecipeIndex, $"DPI HTTP {l7.HttpStatusCode} редирект");
                        return;
                    }

                    if (l7.HttpStatusCode is >= 200 and < 500)
                    {
                        flow.OutcomeRecorded = true;
                        RecordSuccess(flow.HostKey, flow.AppliedRecipeIndex);
                        return;
                    }
                }
            }

            // 4. Валидный TLS ServerHello от реального сервера (без RST и Fatal Alert) уже доказывает пробив ТСПУ!
            flow.ServerPayloadBytes += parsed.PayloadLength;
            if (flow.SawServerHello || flow.ServerPayloadBytes >= 3072)
            {
                flow.OutcomeRecorded = true;
                RecordSuccess(flow.HostKey, flow.AppliedRecipeIndex);
            }
        }
    }

    public void RecordFailure(string hostKey, int failedIndex, string reason)
    {
        if (!_adaptiveEnabled || string.IsNullOrWhiteSpace(hostKey))
            return;

        var rec = _hosts.GetOrAdd(hostKey, _ => new HostRecord(_recipes.Count));
        lock (rec)
        {
            var now = DateTimeOffset.UtcNow;
            if (now - rec.WindowStart > _window)
            {
                rec.WindowStart = now;
                rec.FailureCount = 0;
            }

            rec.FailureCount++;
            rec.UpdatedAt = now;

            if (rec.FailureCount < _failsThreshold)
                return;

            rec.FailureCount = 0;
            rec.WindowStart = now;
            rec.IsLocked = false;

            int cur = Math.Clamp(failedIndex, 0, _recipes.Count - 1);
            rec.Scores[cur] = Math.Max(-20, rec.Scores[cur] - 2);
            UpdateGlobalScore(cur, -2);

            // Умная ортогональная ротация: при сбое предпочитаем рецепт с ДРУГИМ способом отравления
            // и высоким адаптивным рейтингом, чтобы не тратить попытки на похожие варианты!
            int bestIdx = (cur + 1) % _recipes.Count;
            int bestRank = int.MinValue;
            var failedRecipe = _recipes[cur];
            for (int step = 1; step < _recipes.Count; step++)
            {
                int cand = (cur + step) % _recipes.Count;
                var candRecipe = _recipes[cand];
                int rank = rec.Scores[cand] * 10;
                if (candRecipe.PoisonMode != failedRecipe.PoisonMode)
                    rank += 4;
                if (GetGlobalScore(cand) > 0)
                    rank += 3;

                if (rank > bestRank)
                {
                    bestRank = rank;
                    bestIdx = cand;
                }
            }

            rec.CurrentIndex = bestIdx;
            Interlocked.Increment(ref _rotationsCount);
            _emitEvent(new OrchestratorEvent(
                DateTimeOffset.Now,
                "rotate",
                $"{hostKey} → рецепт #{bestIdx + 1} ({_recipes[bestIdx].Name}) [{reason}]",
                hostKey,
                bestIdx + 1));
        }
    }

    public void RecordSuccess(string hostKey, int recipeIndex)
    {
        if (!_adaptiveEnabled || string.IsNullOrWhiteSpace(hostKey))
            return;

        var rec = _hosts.GetOrAdd(hostKey, _ => new HostRecord(_recipes.Count));
        lock (rec)
        {
            int idx = Math.Clamp(recipeIndex, 0, _recipes.Count - 1);
            rec.Scores[idx] = Math.Min(10, rec.Scores[idx] + 1);
            UpdateGlobalScore(idx, +1);
            rec.FailureCount = 0;
            rec.UpdatedAt = DateTimeOffset.UtcNow;

            if (!rec.IsLocked || rec.CurrentIndex != idx)
            {
                rec.CurrentIndex = idx;
                rec.IsLocked = true;
                _emitEvent(new OrchestratorEvent(
                    DateTimeOffset.Now,
                    "success",
                    $"{hostKey} → закреплён рецепт #{idx + 1} ({_recipes[idx].Name})",
                    hostKey,
                    idx + 1));
            }
        }
    }

    public IReadOnlyList<LearnedDomainEntry> GetLearnedDomains()
    {
        var list = new List<LearnedDomainEntry>(_hosts.Count);
        foreach (var (host, rec) in _hosts)
        {
            lock (rec)
            {
                list.Add(new LearnedDomainEntry(host, rec.CurrentIndex + 1, rec.IsLocked, rec.UpdatedAt));
            }
        }

        return list.OrderByDescending(x => x.UpdatedAt).ToList();
    }

    public void Clear()
    {
        _hosts.Clear();
        _flows.Clear();
        lock (_globalScoreLock)
            Array.Clear(_globalRecipeScores);
    }

    private void MaybeCleanupStaleFlows()
    {
        if (_flows.Count <= MaxTrackedFlows)
            return;

        long now = Environment.TickCount64;
        long prev = Volatile.Read(ref _lastCleanupTickMs);
        if (now - prev < 30_000)
            return;

        if (Interlocked.CompareExchange(ref _lastCleanupTickMs, now, prev) == prev)
            CleanupStaleFlows();
    }

    public void CleanupStaleFlows()
    {
        long now = Environment.TickCount64;
        foreach (var (k, v) in _flows)
        {
            long idleMs = now - v.LastActivityTickMs;
            // Долгоживущие WebSocket-соединения с TLS Record Split (+5 байт, напр. Discord Gateway / *.discord.media)
            // нельзя выкидывать через 90 секунд — держим до закрытия сокета или 60 минут тишины!
            long maxIdleMs = (v.OutSeqDelta != 0 && !v.ClientClosed)
                ? 3_600_000L
                : (v.ClientClosed ? 30_000L : 120_000L);

            if (idleMs > maxIdleMs)
                _flows.TryRemove(k, out _);
        }
    }

    private static string FormatIpv4(uint ip) =>
        $"{(ip >> 24) & 0xFF}.{(ip >> 16) & 0xFF}.{(ip >> 8) & 0xFF}.{ip & 0xFF}";
}
