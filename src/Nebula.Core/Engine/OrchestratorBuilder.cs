using Nebula.Core.Models;
using Nebula.Core.PacketEngine;

namespace Nebula.Core.Engine;

/// <summary>Один рецепт (шаг) внутри адаптивного кольца умного оркестратора Nebula v3.0.</summary>
public sealed record OrchestratorRecipe(
    string Id,
    string Name,
    string Tag,
    string Description,
    bool RequiresTcpTimestamps,
    NativeDesyncRecipe NativeRecipe);

/// <summary>Живое событие умного оркестратора Nebula.</summary>
public sealed record OrchestratorEvent(
    DateTimeOffset Timestamp,
    string Kind,
    string Message,
    string? Host = null,
    int? StrategyNumber = null);

/// <summary>Текущее обученное состояние домена/семейства CDN в памяти оркестратора.</summary>
public sealed record LearnedDomainEntry(
    string Host,
    int StrategyNumber,
    bool IsLocked,
    DateTimeOffset UpdatedAt);

/// <summary>
/// Собирает нативную конфигурацию умного адаптивного оркестратора Nebula v3.0:
/// 8 встроенных рецептов с адаптивным скорингом, группировкой 42 CDN-семейств,
/// быстрым RST при тихом дропе, YouTube 4K Window Clamp, QUIC v2 и игровым фильтром.
/// </summary>
public sealed class OrchestratorBuilder
{
    public static IReadOnlyList<OrchestratorRecipe> BuiltInRecipes { get; } =
    [
        new(
            "alt11-sferum",
            "Sferum Fake + Disorder (Универсальный)",
            "Универсальный",
            "Динамический Fake TLS 1.3 (www.sferum.ru) с проверкой Timestamps + обратный Disorder по середине SNI. 100% совместим со всеми роутерами РФ (без дропов Seq < ISN).",
            RequiresTcpTimestamps: true,
            new NativeDesyncRecipe(
                "alt11-sferum", "Sferum Fake + Disorder (Универсальный)", "Универсальный",
                "Fake TLS 1.3 (Sferum) + Disorder.",
                RequiresTcpTimestamps: true,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadTimestamp,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 4, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "google-disorder",
            "Fake Google TLS + Disorder",
            "YouTube / ТСПУ+",
            "Динамический Fake Google TLS 1.3 с проверкой Timestamps + обратный порядок сегментов (Disorder) + QUIC v2. Нулевой оверхед на загрузки.",
            RequiresTcpTimestamps: true,
            new NativeDesyncRecipe(
                "google-disorder", "Fake Google TLS + Disorder", "YouTube / ТСПУ+",
                "Fake Google TLS + Disorder.",
                RequiresTcpTimestamps: true,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.google.com", PoisonMode: FakePoisonMode.BadTimestamp,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                SplitTlsRecord: false)),

        new(
            "md5sig-sferum",
            "TCP MD5Sig + Fake Sferum + Disorder",
            "Cloudflare / Discord",
            "RFC 2385 TCP Option 19 (MD5Sig): Cloudflare/Discord/Google тихо отбрасывают фейк в ядре без RST при любом TTL и без Timestamps + обратный Disorder.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "md5sig-sferum", "TCP MD5Sig + Fake Sferum + Disorder", "Cloudflare / Discord",
                "TCP MD5Sig Fake TLS (Sferum) + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadMd5Sig,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "hostfakesplit",
            "HostFakeSplit (Google SNI)",
            "Анти-DPI",
            "Вставка отравленного фейкового SNI прямо внутрь разрыва доменного имени ClientHello.",
            RequiresTcpTimestamps: true,
            new NativeDesyncRecipe(
                "hostfakesplit", "HostFakeSplit (Google SNI)", "Анти-DPI",
                "Разрыв домена с инъекцией фейкового SNI.",
                RequiresTcpTimestamps: true,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: false,
                FakeTlsSni: "www.google.com", PoisonMode: FakePoisonMode.BadTimestamp,
                FakeRepeats: 4, FakeTtl: 4,
                SplitMode: TcpSplitMode.HostFakeSplit, SplitAtPos1: false, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 5, QuicUpgradeV2: false, QuicPadUdp: true)),

        new(
            "youtube-zero4",
            "Zero4 + BadSeq + MultiSplit",
            "Жёсткий ТСПУ",
            "Агрессивный рецепт без TCP Timestamps: Zero4 + Fake Google TLS (BadSeq/BadAck) + тройной MultiSplit по границам SNI.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "youtube-zero4", "Zero4 + BadSeq + MultiSplit", "Жёсткий ТСПУ",
                "Zero4 + BadSeq/BadAck + тройной MultiSplit.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: true, SendFakeTls: true,
                FakeTlsSni: "www.google.com", PoisonMode: FakePoisonMode.BadSeqAck,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.MultiSplit, SplitAtPos1: false, SplitAtMidSld: true, SplitAtSldEdges: true,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "badseq-no-ts",
            "Без Timestamps (BadSeq + 4PDA)",
            "Без tcp_ts",
            "Работает на провайдерах и роутерах, режущих TCP Timestamps: Fake 4PDA (BadSeq/BadAck) + Disorder.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "badseq-no-ts", "Без Timestamps (BadSeq + 4PDA)", "Без tcp_ts",
                "Fake 4PDA + Disorder без tcp_ts.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "4pda.to", PoisonMode: FakePoisonMode.BadSeqAck,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 5, QuicUpgradeV2: false, QuicPadUdp: true)),

        new(
            "white-sni-max",
            "Белый SNI РФ (Max.ru + AutoTTL + Disorder)",
            "Мобильные сети",
            "Маскировка под разрешённый российский SNI (max.ru) с авторасчётом TTL по хопам + Disorder (без дропов на домашних роутерах).",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "white-sni-max", "Белый SNI РФ (Max.ru + AutoTTL + Disorder)", "Мобильные сети",
                "Белый SNI max.ru + AutoTTL + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "max.ru", PoisonMode: FakePoisonMode.AutoTtl,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "seqovl-sferum",
            "Deep SeqOverlap 661B (Sferum)",
            "Спецрежим",
            "Глубокое TCP-перекрытие (661 Б назад с белым ClientHello Sferum). Для прямых подключений и роутеров, пропускающих Seq < ISN+1.",
            RequiresTcpTimestamps: true,
            new NativeDesyncRecipe(
                "seqovl-sferum", "Deep SeqOverlap 661B (Sferum)", "Спецрежим",
                "Fake TLS (Sferum) + Deep SeqOverlap 661B.",
                RequiresTcpTimestamps: true,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadTimestamp,
                FakeRepeats: 4, FakeTtl: 4,
                SplitMode: TcpSplitMode.SeqOverlap, SplitAtPos1: false, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 4, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "fake-tls-rnd",
            "BadChecksum + MidSLD Split",
            "Облака / CF",
            "Фейковый TLS 1.3 с битой контрольной суммой (сервер отбрасывает, DPI принимает) + разбиение по середине SNI.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "fake-tls-rnd", "BadChecksum + MidSLD Split", "Облака / CF",
                "BadChecksum Fake TLS + MidSLD Split.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.google.com", PoisonMode: FakePoisonMode.BadChecksum,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.MultiSplit, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 5, QuicUpgradeV2: false, QuicPadUdp: true)),

        new(
            "tlsrec3-md5-disorder",
            "Резерв: 3× TLS Record Split + MD5Sig + Disorder",
            "Резерв ТСПУ+",
            "Запасной метод против нового stateful ТСПУ: разрезает ClientHello на 3 валидные TLS-записи (+10 Б) прямо внутри заголовка Handshake и SNI + TCP MD5Sig + Disorder.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "tlsrec3-md5-disorder", "Резерв: 3× TLS Record Split + MD5Sig + Disorder", "Резерв ТСПУ+",
                "3× TLS Record Split (+10 Б) + MD5Sig + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadMd5Sig,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: false, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                SplitTlsRecord: true, TlsRecordSplitCount: 3, RotateWhiteSni: true)),

        new(
            "hybrid-ttl-md5-micro",
            "Резерв: Hybrid AutoTTL+MD5Sig + MicroDisorder",
            "Резерв ТСПУ+",
            "Двойное отравление (AutoTTL + TCP Option 19 MD5Sig) с ротацией 4 белых SNI + микро-нарезка SNI по 2-3 байта в обратном порядке (MicroDisorder).",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "hybrid-ttl-md5-micro", "Резерв: Hybrid AutoTTL+MD5Sig + MicroDisorder", "Резерв ТСПУ+",
                "Hybrid AutoTTL+MD5Sig + 4× White SNI + MicroDisorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.HybridTtlMd5,
                FakeRepeats: 8, FakeTtl: 4,
                SplitMode: TcpSplitMode.MicroDisorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                RotateWhiteSni: true)),

        new(
            "multisni-autottl-split",
            "Резерв: Multi-SNI (4 РФ домена) + Zero4 + AutoTTL",
            "Резерв ТСПУ+",
            "Ротация 4 разных белых SNI (sferum, max, 5ka, google) в одной пачке фейков + Zero4 + AutoTTL + Disorder. Устойчив к блокировке отдельного белого SNI.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "multisni-autottl-split", "Резерв: Multi-SNI (4 РФ домена) + Zero4 + AutoTTL", "Резерв ТСПУ+",
                "4× Multi-SNI Rotation + Zero4 + AutoTTL + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: true, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.AutoTtl,
                FakeRepeats: 8, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                RotateWhiteSni: true)),

        new(
            "fakedsplit-aggressive",
            "Low-TTL Fake + Disorder",
            "Резервный",
            "Классический приём Low-TTL (TTL=4 умирает сразу после ТСПУ) + обратный порядок сегментов Disorder.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "fakedsplit-aggressive", "Low-TTL Fake + Disorder", "Резервный",
                "Low-TTL (4) Fake TLS + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: true, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "5ka.ru", PoisonMode: FakePoisonMode.LowTtl,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true))
    ];

    private readonly NebulaPaths _paths;

    public OrchestratorBuilder(NebulaPaths paths)
    {
        _paths = paths;
    }

    public IReadOnlyList<OrchestratorRecipe> ResolveOrderedRecipes(OrchestratorSettings settings)
    {
        var byId = BuiltInRecipes.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        var result = new List<OrchestratorRecipe>();

        foreach (var id in settings.EnabledRecipes)
        {
            if (byId.TryGetValue(id, out var r) && !result.Contains(r))
                result.Add(r);
        }

        if (result.Count < 2)
        {
            foreach (var fallback in BuiltInRecipes.Take(4))
            {
                if (!result.Contains(fallback))
                    result.Add(fallback);
            }
        }

        return result;
    }

    /// <summary>Собирает CompiledStrategy на основе нативного C# движка NebulaPacketSession.</summary>
    public CompiledStrategy Build(NebulaSettings settings)
    {
        var orch = settings.Orchestrator;
        var ordered = ResolveOrderedRecipes(orch);
        var tunedRecipes = ordered
            .Select(r => ApplyTuning(r.NativeRecipe, settings.Tuning))
            .ToList();

        var filter = NebulaPacketSession.BuildWinDivertFilter(
            settings,
            needInboundForOrchestrator: true,
            requiresFullTcpStream: tunedRecipes.Any(r => r.SplitTlsRecord));
        var sessionConfig = new NativeEngineSessionConfig(
            DisplayName: $"Умный оркестратор Nebula ({tunedRecipes.Count} рецептов)",
            WinDivertFilter: filter,
            Recipes: tunedRecipes,
            AdaptiveOrchestratorEnabled: true,
            OrchestratorSettings: orch,
            YoutubeWsMode: settings.YoutubeWsMode,
            QuicMode: settings.Tuning.QuicMode,
            GameFilterMode: settings.GameFilterMode,
            GameTcpRanges: NebulaPacketSession.ParsePortRanges(settings.GameFilterTcpPorts),
            GameUdpRanges: NebulaPacketSession.ParsePortRanges(settings.GameFilterUdpPorts),
            DedicatedDiscordVoice: orch.DedicatedDiscordProfiles,
            VerboseLog: orch.VerboseOrchestratorLog || settings.Tuning.EnableDebugLog);

        var summary = $"Nebula Native Engine v3.0 · Adaptive Ring ({tunedRecipes.Count}) · " +
                      $"fails={orch.FailsThreshold}, time={orch.WindowSeconds}s, retrans={orch.RetransThreshold} · " +
                      $"YT-WS={settings.YoutubeWsMode} · QUIC={settings.Tuning.QuicMode} · GameFilter={settings.GameFilterMode}";

        var info = new StrategyInfo
        {
            Id = "nebula-smart-orchestrator",
            Name = $"Умный оркестратор Nebula ({tunedRecipes.Count} рецептов)",
            Description = $"Нативный самообучающийся оркестратор на C#: 42 CDN-семейства, адаптивный скоринг, быстрый RST (fails={orch.FailsThreshold}, time={orch.WindowSeconds}с).",
            Category = "Умные",
            RawArguments = summary,
            IsRecommended = true,
            IsSmartOrchestrator = true,
            UsesTcpTimestamps = tunedRecipes.Any(r => r.RequiresTcpTimestamps),
            SortOrder = 0
        };

        return new CompiledStrategy(info, _paths.WinDivertDllPath, _paths.BinDir, sessionConfig, summary);
    }

    public static NativeDesyncRecipe ApplyTuning(NativeDesyncRecipe recipe, BypassTuningSettings tuning)
    {
        var sni = string.Equals(tuning.TlsFakeBlob, "default", StringComparison.OrdinalIgnoreCase)
            ? recipe.FakeTlsSni
            : SyntheticPackets.ResolveWhiteSni(tuning.TlsFakeBlob);

        int reps = ScaleRepeats(recipe.FakeRepeats, tuning.RepeatsProfile);
        int quicReps = tuning.QuicMode == QuicBypassMode.Disabled
            ? 0
            : ScaleRepeats(recipe.QuicFakeRepeats, tuning.RepeatsProfile);
        bool quicV2 = tuning.QuicMode == QuicBypassMode.UpgradeV2 && recipe.QuicUpgradeV2;

        return recipe with
        {
            FakeTlsSni = sni,
            FakeRepeats = reps,
            QuicFakeRepeats = quicReps,
            QuicUpgradeV2 = quicV2
        };
    }

    public static int ScaleRepeats(int baseCount, RepeatsProfile profile) => profile switch
    {
        RepeatsProfile.Light => Math.Max(1, (int)Math.Round(baseCount * 0.6)),
        RepeatsProfile.Aggressive => Math.Min(16, (int)Math.Round(baseCount * 1.5)),
        _ => baseCount
    };
}
