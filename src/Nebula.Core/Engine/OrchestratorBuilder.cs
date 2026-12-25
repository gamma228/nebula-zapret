using Nebula.Core.Models;
using Nebula.Core.PacketEngine;

namespace Nebula.Core.Engine;

/// <summary>Один рецепт (шаг) внутри адаптивного кольца умного оркестратора Nebula v3.5.</summary>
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
/// Собирает нативную конфигурацию умного адаптивного оркестратора Nebula v3.5:
/// 25 встроенных рецептов (включая универсальные zero-overhead, гибридные MD5Sig/BadAck/AutoTTL,
/// FakeDisorder, HostFakeDisorder, MicroDisorder, игровые, мобильные и резервные ТСПУ+),
/// группировка 60 CDN-семейств, ортогональная ротация, YouTube 4K Window Clamp, QUIC v2 и игровой фильтр.
/// </summary>
public sealed class OrchestratorBuilder
{
    /// <summary>Компактное кольцо из 6 ортогональных универсальных рецептов для мгновенного подбора.</summary>
    public static IReadOnlyList<string> CompactUniversalRecipeIds { get; } =
    [
        "alt11-sferum",
        "md5sig-sferum",
        "universal-hybrid-ts-md5",
        "universal-badack-disorder",
        "universal-fakedisorder-autottl",
        "hybrid-ttl-md5-micro"
    ];

    /// <summary>Рекомендуемое универсальное zero-overhead кольцо по умолчанию (16 рецептов, 100% скорость загрузок).</summary>
    public static IReadOnlyList<string> DefaultUniversalRecipeIds { get; } =
    [
        "alt11-sferum",
        "md5sig-sferum",
        "universal-hybrid-ts-md5",
        "universal-badack-disorder",
        "universal-fakedisorder-autottl",
        "hybrid-ttl-md5-micro",
        "universal-hostfake-disorder",
        "universal-badack-autottl",
        "universal-md5-multisplit",
        "google-disorder",
        "multisni-autottl-split",
        "universal-pure-microdisorder",
        "hostfakesplit",
        "youtube-zero4",
        "badseq-no-ts",
        "white-sni-max"
    ];

    /// <summary>Все 22 быстрых zero-overhead + router-safe рецепта (без сдвига Seq и без перехвата загрузок).</summary>
    public static IReadOnlyList<string> AllFastZeroOverheadRecipeIds { get; } =
    [
        "alt11-sferum",
        "md5sig-sferum",
        "universal-hybrid-ts-md5",
        "universal-badack-disorder",
        "universal-fakedisorder-autottl",
        "hybrid-ttl-md5-micro",
        "universal-hostfake-disorder",
        "universal-badack-autottl",
        "universal-md5-multisplit",
        "google-disorder",
        "multisni-autottl-split",
        "universal-pure-microdisorder",
        "hostfakesplit",
        "youtube-zero4",
        "badseq-no-ts",
        "white-sni-max",
        "universal-vk-badack-hostfake",
        "universal-gaming-steam-md5",
        "fake-tls-rnd",
        "fakedsplit-aggressive",
        "mobile-lowttl3-fakedisorder",
        "fortress-double-fake"
    ];

    public static IReadOnlyList<OrchestratorRecipe> BuiltInRecipes { get; } =
    [
        // === TIER 1: УНИВЕРСАЛЬНЫЕ ЧЕМПИОНЫ (ортогональные методы, 0% оверхед на загрузки) ===

        new(
            "alt11-sferum",
            "Sferum Fake + Disorder (Универсальный #1)",
            "Универсальный",
            "Динамический Fake TLS 1.3 (www.sferum.ru) с проверкой Timestamps + обратный Disorder по середине SNI. 100% совместим со всеми роутерами РФ.",
            RequiresTcpTimestamps: true,
            new NativeDesyncRecipe(
                "alt11-sferum", "Sferum Fake + Disorder (Универсальный #1)", "Универсальный",
                "Fake TLS 1.3 (Sferum) + Disorder.",
                RequiresTcpTimestamps: true,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadTimestamp,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 4, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "md5sig-sferum",
            "TCP MD5Sig + Fake Sferum + Disorder (Универсальный #2)",
            "Универсальный / CF",
            "RFC 2385 TCP Option 19 (MD5Sig): Cloudflare/Discord/Google/YouTube тихо отбрасывают фейк без RST при любом TTL и без Timestamps + обратный Disorder.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "md5sig-sferum", "TCP MD5Sig + Fake Sferum + Disorder (Универсальный #2)", "Универсальный / CF",
                "TCP MD5Sig Fake TLS (Sferum) + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadMd5Sig,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "universal-hybrid-ts-md5",
            "Hybrid TS+MD5Sig + 8× White SNI + Disorder",
            "Универсальный",
            "Двойное отравление (BadTimestamp + TCP Option 19 MD5Sig) с ротацией 8 российских белых SNI + Disorder. Выживает даже если провайдер режет Timestamps или MD5.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "universal-hybrid-ts-md5", "Hybrid TS+MD5Sig + 8× White SNI + Disorder", "Универсальный",
                "Hybrid BadTimestamp+MD5Sig + 8× White SNI + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.HybridTsMd5,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                RotateWhiteSni: true)),

        new(
            "universal-badack-disorder",
            "Exact-Seq BadAck + 8× White SNI + Disorder",
            "Универсальный",
            "Фейк с точным Seq=S (stateful ТСПУ принимает его в поток!) и ACK вне окна (RFC 5961 — сервер тихо отбрасывает без RST). Не зависит ни от TTL, ни от Timestamps.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "universal-badack-disorder", "Exact-Seq BadAck + 8× White SNI + Disorder", "Универсальный",
                "BadAckOnly (Seq=S) + 8× White SNI + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadAckOnly,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                RotateWhiteSni: true)),

        new(
            "universal-fakedisorder-autottl",
            "FakeDisorder (Tail→Fake→Head) + AutoTTL",
            "Универсальный",
            "Вставка белого фейка (AutoTTL по хопам) МЕЖДУ обратным хвостом и головой ClientHello: буферизующий ТСПУ первым видит белый SNI и снимает поток с проверки.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "universal-fakedisorder-autottl", "FakeDisorder (Tail→Fake→Head) + AutoTTL", "Универсальный",
                "AutoTTL + FakeDisorder (Tail -> Fake -> Head).",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "max.ru", PoisonMode: FakePoisonMode.AutoTtl,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.FakeDisorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                RotateWhiteSni: true)),

        new(
            "hybrid-ttl-md5-micro",
            "Hybrid AutoTTL+MD5Sig + MicroDisorder",
            "Универсальный ТСПУ+",
            "Двойное отравление (AutoTTL + TCP Option 19 MD5Sig) с ротацией 8 белых SNI + микро-нарезка SNI по 2-3 байта в обратном порядке (MicroDisorder).",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "hybrid-ttl-md5-micro", "Hybrid AutoTTL+MD5Sig + MicroDisorder", "Универсальный ТСПУ+",
                "Hybrid AutoTTL+MD5Sig + 8× White SNI + MicroDisorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.HybridTtlMd5,
                FakeRepeats: 8, FakeTtl: 4,
                SplitMode: TcpSplitMode.MicroDisorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                RotateWhiteSni: true)),

        new(
            "universal-hostfake-disorder",
            "HostFakeDisorder (MD5Sig + Reverse SNI)",
            "Универсальный",
            "Обратный HostFakeSplit: разрезает SNI пополам, вклеивает внутрь отравленный MD5Sig-домен (www.sferum.ru) и отправляет части в обратном порядке.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "universal-hostfake-disorder", "HostFakeDisorder (MD5Sig + Reverse SNI)", "Универсальный",
                "MD5Sig + HostFakeDisorder (обратная инъекция SNI).",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: false,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadMd5Sig,
                FakeRepeats: 4, FakeTtl: 4,
                SplitMode: TcpSplitMode.HostFakeDisorder, SplitAtPos1: false, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 5, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "universal-badack-autottl",
            "Hybrid BadAck+AutoTTL + SLD Disorder (Yandex)",
            "Универсальный",
            "Тройная броня: точный Seq=S + ACK вне окна + AutoTTL + 5-сегментный обратный Disorder по всем границам SNI под прикрытием yandex.ru.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "universal-badack-autottl", "Hybrid BadAck+AutoTTL + SLD Disorder (Yandex)", "Универсальный",
                "HybridBadAckAutoTtl + SLD-edge Disorder (yandex.ru).",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "yandex.ru", PoisonMode: FakePoisonMode.HybridBadAckAutoTtl,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: true,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "universal-md5-multisplit",
            "MD5Sig + Forward MultiSplit (Ozon / Строгий NAT)",
            "Строгий роутер",
            "Прямой порядок сегментов (MultiSplit по границам SNI) + TCP MD5Sig (ozon.ru). Идеально для строгих домашних роутеров и NAT, не любящих обратный Disorder.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "universal-md5-multisplit", "MD5Sig + Forward MultiSplit (Ozon / Строгий NAT)", "Строгий роутер",
                "MD5Sig + Forward MultiSplit (ozon.ru).",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "ozon.ru", PoisonMode: FakePoisonMode.BadMd5Sig,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.MultiSplit, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: true,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true)),

        // === TIER 2: СПЕЦИАЛИЗИРОВАННЫЕ ZERO-OVERHEAD (YouTube, Multi-SNI, Zero-Fake, Анти-DPI, Мобильные) ===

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
            "multisni-autottl-split",
            "Multi-SNI (8 РФ доменов) + Zero4 + AutoTTL",
            "Multi-SNI РФ",
            "Ротация 8 разных белых SNI (sferum, max, 5ka, yandex, vk, ozon, rutube, google) в одной пачке + Zero4 + AutoTTL + Disorder. Устойчив к блокировке одного SNI.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "multisni-autottl-split", "Multi-SNI (8 РФ доменов) + Zero4 + AutoTTL", "Multi-SNI РФ",
                "8× Multi-SNI Rotation + Zero4 + AutoTTL + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: true, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.AutoTtl,
                FakeRepeats: 8, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                RotateWhiteSni: true)),

        new(
            "universal-pure-microdisorder",
            "Чистый MicroDisorder (0 фейков / Ультралёгкий)",
            "Универсальный / Лёгкий",
            "Ноль фейковых пакетов! Только обратная микро-нарезка SNI по 2-3 байта — работает там, где провайдер или CDN режет любые фейковые пакеты.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "universal-pure-microdisorder", "Чистый MicroDisorder (0 фейков / Ультралёгкий)", "Универсальный / Лёгкий",
                "Zero-fake MicroDisorder (2-3B reverse SNI slicing).",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: false,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadAckOnly,
                FakeRepeats: 1, FakeTtl: 4,
                SplitMode: TcpSplitMode.MicroDisorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 4, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "hostfakesplit",
            "HostFakeSplit (Google SNI)",
            "Анти-DPI",
            "Классическая прямая вставка отравленного фейкового SNI прямо внутрь разрыва доменного имени ClientHello.",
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
            "Работает на провайдерах и роутерах, режущих TCP Timestamps: Fake 4PDA (BadSeq/BadAck) + Disorder. Отлично для SoundCloud и Fastly.",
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

        // === TIER 3: ДОПОЛНИТЕЛЬНЫЕ ZERO-OVERHEAD РЕЦЕПТЫ (Игры, VK, BadSum, Low-TTL, Fortress) ===

        new(
            "universal-vk-badack-hostfake",
            "BadAck + HostFakeSplit (VK.com)",
            "Анти-DPI",
            "Прямая вставка vk.com внутрь SNI через точный Seq=S + BadAck (без зависимости от Timestamps и TTL). Отлично пробивает строгие корпоративные/провайдерские NAT.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "universal-vk-badack-hostfake", "BadAck + HostFakeSplit (VK.com)", "Анти-DPI",
                "BadAckOnly + HostFakeSplit (vk.com).",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: false,
                FakeTlsSni: "vk.com", PoisonMode: FakePoisonMode.BadAckOnly,
                FakeRepeats: 4, FakeTtl: 4,
                SplitMode: TcpSplitMode.HostFakeSplit, SplitAtPos1: false, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 5, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "universal-gaming-steam-md5",
            "Игровой Universal (SteamStatic + MD5Sig + FakeDisorder)",
            "Игры / Roblox",
            "Быстрый профиль с минимальным пингом для Roblox, Discord CDN, Steam и игровых серверов: STUN + MD5Sig (steamstatic.com) + FakeDisorder.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "universal-gaming-steam-md5", "Игровой Universal (SteamStatic + MD5Sig + FakeDisorder)", "Игры / Roblox",
                "STUN + MD5Sig (steamstatic.com) + FakeDisorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: true, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "steamstatic.com", PoisonMode: FakePoisonMode.BadMd5Sig,
                FakeRepeats: 4, FakeTtl: 4,
                SplitMode: TcpSplitMode.FakeDisorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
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
            "fakedsplit-aggressive",
            "Low-TTL 4 + STUN + Disorder (5ka.ru)",
            "Резервный",
            "Классический приём Low-TTL (TTL=4 умирает сразу после ТСПУ) + STUN-приманка + обратный порядок сегментов Disorder.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "fakedsplit-aggressive", "Low-TTL 4 + STUN + Disorder (5ka.ru)", "Резервный",
                "Low-TTL (4) Fake TLS + STUN + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: true, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "5ka.ru", PoisonMode: FakePoisonMode.LowTtl,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "mobile-lowttl3-fakedisorder",
            "Мобильный 4G/5G (TTL=3 + FakeDisorder)",
            "Мобильные сети",
            "Сверхкороткий TTL=3 + FakeDisorder под max.ru для мобильных операторов (МТС, МегаФон, Т2, Билайн), где ТСПУ стоит в 1–2 хопах.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "mobile-lowttl3-fakedisorder", "Мобильный 4G/5G (TTL=3 + FakeDisorder)", "Мобильные сети",
                "Low-TTL (3) + FakeDisorder (max.ru).",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "max.ru", PoisonMode: FakePoisonMode.LowTtl,
                FakeRepeats: 6, FakeTtl: 3,
                SplitMode: TcpSplitMode.FakeDisorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true)),

        new(
            "fortress-double-fake",
            "Fortress Max (STUN + Zero4 + 10× Hybrid + Disorder)",
            "Жёсткий ТСПУ",
            "Максимальная плотность zero-overhead: STUN + Zero4 + 10× гибридных AutoTTL+MD5Sig фейков с ротацией 8 белых SNI + Disorder.",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "fortress-double-fake", "Fortress Max (STUN + Zero4 + 10× Hybrid + Disorder)", "Жёсткий ТСПУ",
                "STUN + Zero4 + 10× HybridTtlMd5 (8× SNI) + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: true, SendFakeZero4: true, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.HybridTtlMd5,
                FakeRepeats: 10, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: true, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 8, QuicUpgradeV2: true, QuicPadUdp: true,
                RotateWhiteSni: true)),

        // === TIER 4: ГЛУБОКИЕ СПЕЦ-РЕЦЕПТЫ (опционально: Deep SeqOverlap и Multi-Record TLS Split) ===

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
            "tlsrec2-md5-disorder",
            "Резерв: 2× TLS Record Split + MD5Sig + Disorder",
            "Резерв ТСПУ+",
            "Разрезает ClientHello на 2 валидные TLS-записи (+5 Б) ровно в середине SNI + TCP MD5Sig + ротация 8 SNI + Disorder. (Включает full-stream трансляцию Seq/Ack.)",
            RequiresTcpTimestamps: false,
            new NativeDesyncRecipe(
                "tlsrec2-md5-disorder", "Резерв: 2× TLS Record Split + MD5Sig + Disorder", "Резерв ТСПУ+",
                "2× TLS Record Split (+5 Б) + MD5Sig + Disorder.",
                RequiresTcpTimestamps: false,
                SendFakeStun: false, SendFakeZero4: false, SendFakeTls: true,
                FakeTlsSni: "www.sferum.ru", PoisonMode: FakePoisonMode.BadMd5Sig,
                FakeRepeats: 6, FakeTtl: 4,
                SplitMode: TcpSplitMode.Disorder, SplitAtPos1: false, SplitAtMidSld: true, SplitAtSldEdges: false,
                ZeroIpId: true, QuicFakeRepeats: 6, QuicUpgradeV2: true, QuicPadUdp: true,
                SplitTlsRecord: true, TlsRecordSplitCount: 2, RotateWhiteSni: true)),

        new(
            "tlsrec3-md5-disorder",
            "Резерв: 3× TLS Record Split + MD5Sig + Disorder",
            "Резерв ТСПУ+",
            "Бронебойный метод против нового stateful ТСПУ: разрезает ClientHello на 3 валидные TLS-записи (+10 Б) внутри Handshake и SNI + TCP MD5Sig + 8× SNI + Disorder.",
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
                SplitTlsRecord: true, TlsRecordSplitCount: 3, RotateWhiteSni: true))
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
            foreach (var fallback in BuiltInRecipes.Take(6))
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

        var summary = $"Nebula Native Engine v3.5 · Adaptive Ring ({tunedRecipes.Count}/{BuiltInRecipes.Count}) · " +
                      $"fails={orch.FailsThreshold}, time={orch.WindowSeconds}s, retrans={orch.RetransThreshold} · " +
                      $"YT-WS={settings.YoutubeWsMode} · QUIC={settings.Tuning.QuicMode} · GameFilter={settings.GameFilterMode}";

        var info = new StrategyInfo
        {
            Id = "nebula-smart-orchestrator",
            Name = $"Умный оркестратор Nebula ({tunedRecipes.Count} рецептов)",
            Description = $"Нативный самообучающийся оркестратор на C#: 60 CDN-семейств, ортогональная ротация из {tunedRecipes.Count} рецептов (fails={orch.FailsThreshold}, time={orch.WindowSeconds}с).",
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
