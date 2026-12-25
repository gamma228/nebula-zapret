using System.Text.RegularExpressions;
using Nebula.Core.Models;
using Nebula.Core.PacketEngine;

namespace Nebula.Core.Engine;

/// <summary>Описание нативного пресета обхода DPI движка Nebula v3.0.</summary>
public sealed record StrategyInfo
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Description { get; init; }
    public required string Category { get; init; }
    public required string RawArguments { get; init; }
    public string? SourceFile { get; init; }
    public bool IsRecommended { get; init; }
    public bool IsCustom { get; init; }
    public bool IsSmartOrchestrator { get; init; }
    public bool UsesTcpTimestamps { get; init; }
    public int SortOrder { get; init; }

    public override string ToString() => Name;
}

/// <summary>Скомпилированная конфигурация запуска нативного движка Nebula v3.0.</summary>
public sealed record CompiledStrategy(
    StrategyInfo Strategy,
    string DriverDllPath,
    string WorkingDirectory,
    NativeEngineSessionConfig SessionConfig,
    string CommandPreview);

/// <summary>Вариант белого SNI для динамической генерации Fake TLS 1.3 / QUIC в памяти.</summary>
public sealed record BlobOption(string Id, string Label)
{
    public override string ToString() => Label;
}

/// <summary>
/// Каталог 100% нативных пресетов Nebula v3.0 (без .bat и статических .bin файлов).
/// Поддерживает пользовательский компактный DSL (например: poison=badts split=disorder sni=www.sferum.ru repeats=6 ttl=4).
/// </summary>
public sealed class StrategyCatalog
{
    private static readonly Regex PortRangeRegex = new(@"^\d{1,5}(-\d{1,5})?(,\s*\d{1,5}(-\d{1,5})?)*$", RegexOptions.Compiled);

    public static IReadOnlyList<BlobOption> TlsFakeBlobOptions { get; } =
    [
        new("default", "Как в пресете (по умолчанию)"),
        new("tls_sferum", "Sferum (www.sferum.ru) — РФ белый SNI"),
        new("tls_onetrust", "Max.ru (max.ru) — РФ белый SNI"),
        new("tls_yandex", "Яндекс (yandex.ru) — РФ белый SNI"),
        new("tls_vk", "VK (vk.com) — РФ белый SNI"),
        new("tls_ozon", "Ozon (ozon.ru) — РФ белый SNI"),
        new("tls_rutube", "RuTube (rutube.ru) — РФ белый SNI"),
        new("tls_5ka", "5ka.ru — РФ белый SNI"),
        new("tls_4pda", "4PDA (4pda.to)"),
        new("tls_google", "Google (www.google.com)"),
        new("tls_steamstatic", "Steam Static (steamstatic.com)"),
        new("tls_steam_chat", "Steam Chat (steam-chat.com)"),
        new("tls_awswaf", "AWS WAF (awswaf.com)"),
        new("tls_teamspeak", "TeamSpeak (teamspeak.com)"),
        new("tls_sochi_park", "Sochi Park (sochipark.ru)")
    ];

    public static IReadOnlyList<BlobOption> QuicFakeBlobOptions { get; } =
    [
        new("default", "Как в пресете (динамический QUIC v1/v2)"),
        new("quic_google2", "QUIC v1 1250 Б (классический)"),
        new("quic_google3", "QUIC v2 Upgrade (RFC 9369)"),
        new("quic_4pda", "QUIC + UDP Padding 1300 Б")
    ];

    private readonly NebulaPaths _paths;

    public StrategyCatalog(NebulaPaths paths)
    {
        _paths = paths;
    }

    /// <summary>Загружает все 16 встроенных нативных пресетов Nebula v3.0 + пользовательские пресеты.</summary>
    public IReadOnlyList<StrategyInfo> LoadAll(IEnumerable<CustomStrategyDefinition>? customStrategies = null)
    {
        var list = new List<StrategyInfo>(BuiltInPresets.Select(p => p.Info));

        if (customStrategies is not null)
        {
            int idx = 0;
            foreach (var custom in customStrategies)
            {
                if (string.IsNullOrWhiteSpace(custom.RawArguments))
                    continue;

                var parsed = ParseCustomRecipeDsl(custom.Id, custom.Name, custom.RawArguments);
                list.Add(new StrategyInfo
                {
                    Id = custom.Id,
                    Name = custom.Name,
                    Description = string.IsNullOrWhiteSpace(custom.Description)
                        ? "Пользовательский нативный пресет Nebula."
                        : custom.Description,
                    Category = "Свои",
                    RawArguments = custom.RawArguments.Trim(),
                    IsCustom = true,
                    IsSmartOrchestrator = custom.RawArguments.Contains("adaptive=true", StringComparison.OrdinalIgnoreCase),
                    UsesTcpTimestamps = parsed.RequiresTcpTimestamps,
                    SortOrder = 200 + idx++
                });
            }
        }

        return list
            .OrderBy(s => s.SortOrder)
            .ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public CompiledStrategy Compile(StrategyInfo strategy, NebulaSettings settings)
    {
        var builtIn = BuiltInPresets.FirstOrDefault(p => p.Info.Id.Equals(strategy.Id, StringComparison.OrdinalIgnoreCase));

        List<NativeDesyncRecipe> recipes;
        bool adaptive;

        if (builtIn is not null)
        {
            recipes = builtIn.Recipes.Select(r => OrchestratorBuilder.ApplyTuning(r, settings.Tuning)).ToList();
            adaptive = builtIn.Info.IsSmartOrchestrator && recipes.Count > 1;
        }
        else
        {
            var custom = ParseCustomRecipeDsl(strategy.Id, strategy.Name, strategy.RawArguments);
            recipes = [OrchestratorBuilder.ApplyTuning(custom, settings.Tuning)];
            adaptive = false;
        }

        // Применяем возможные override-флаги из Tuning.ExtraArguments (например: ttl=3 sni=max.ru)
        if (!string.IsNullOrWhiteSpace(settings.Tuning.ExtraArguments))
            recipes = recipes.Select(r => ApplyExtraDslOverrides(r, settings.Tuning.ExtraArguments)).ToList();

        var filter = NebulaPacketSession.BuildWinDivertFilter(
            settings,
            needInboundForOrchestrator: adaptive || recipes.Any(r => PacketDesyncTransforms.UsesAutoTtl(r.PoisonMode) || r.SplitTlsRecord),
            requiresFullTcpStream: recipes.Any(r => r.SplitTlsRecord));
        var sessionConfig = new NativeEngineSessionConfig(
            DisplayName: strategy.Name,
            WinDivertFilter: filter,
            Recipes: recipes,
            AdaptiveOrchestratorEnabled: adaptive,
            OrchestratorSettings: settings.Orchestrator,
            YoutubeWsMode: settings.YoutubeWsMode,
            QuicMode: settings.Tuning.QuicMode,
            GameFilterMode: settings.GameFilterMode,
            GameTcpRanges: NebulaPacketSession.ParsePortRanges(settings.GameFilterTcpPorts),
            GameUdpRanges: NebulaPacketSession.ParsePortRanges(settings.GameFilterUdpPorts),
            DedicatedDiscordVoice: settings.Orchestrator.DedicatedDiscordProfiles,
            VerboseLog: settings.Tuning.EnableDebugLog || (adaptive && settings.Orchestrator.VerboseOrchestratorLog));

        var first = recipes[0];
        var preview = $"Nebula Native Engine v3.0 · {strategy.Name} · " +
                      $"poison={first.PoisonMode}, split={first.SplitMode}, sni={first.FakeTlsSni}, repeats={first.FakeRepeats}, " +
                      $"QUIC={settings.Tuning.QuicMode}, YT-WS={settings.YoutubeWsMode}, GameFilter={settings.GameFilterMode}";

        return new CompiledStrategy(strategy, _paths.WinDivertDllPath, _paths.BinDir, sessionConfig, preview);
    }

    public static string MakeSlug(string input)
    {
        var sb = new System.Text.StringBuilder();
        bool lastDash = false;
        foreach (char ch in (input ?? string.Empty).Trim().ToLowerInvariant())
        {
            if (char.IsLetterOrDigit(ch))
            {
                sb.Append(ch);
                lastDash = false;
            }
            else if (!lastDash && sb.Length > 0)
            {
                sb.Append('-');
                lastDash = true;
            }
        }

        return sb.ToString().Trim('-');
    }

    public static bool IsValidPortRange(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        if (!PortRangeRegex.IsMatch(raw.Trim()))
            return false;

        foreach (var token in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parts = token.Split('-');
            if (parts.Length == 1)
            {
                if (!int.TryParse(parts[0], out int p) || p < 1 || p > 65535)
                    return false;
            }
            else if (parts.Length == 2)
            {
                if (!int.TryParse(parts[0], out int a) || !int.TryParse(parts[1], out int b) || a < 1 || b > 65535 || a > b)
                    return false;
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    public static NativeDesyncRecipe ParseCustomRecipeDsl(string id, string name, string dsl)
    {
        var baseRecipe = OrchestratorBuilder.BuiltInRecipes[0].NativeRecipe with { Id = id, Name = name };
        return ApplyExtraDslOverrides(baseRecipe, dsl);
    }

    private static NativeDesyncRecipe ApplyExtraDslOverrides(NativeDesyncRecipe recipe, string dsl)
    {
        var r = recipe;
        foreach (var token in dsl.Split([' ', '\t', '\r', '\n', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = token.IndexOf('=');
            if (eq <= 0 || eq >= token.Length - 1)
                continue;

            var key = token[..eq].Trim().ToLowerInvariant();
            var val = token[(eq + 1)..].Trim();

            switch (key)
            {
                case "poison":
                    r = val.ToLowerInvariant() switch
                    {
                        "badts" or "ts" or "badtimestamp" => r with { PoisonMode = FakePoisonMode.BadTimestamp, RequiresTcpTimestamps = true },
                        "badseq" or "badseqack" or "seq" => r with { PoisonMode = FakePoisonMode.BadSeqAck, RequiresTcpTimestamps = false },
                        "ttl" or "lowttl" => r with { PoisonMode = FakePoisonMode.LowTtl, RequiresTcpTimestamps = false },
                        "autottl" => r with { PoisonMode = FakePoisonMode.AutoTtl, RequiresTcpTimestamps = false },
                        "badsum" or "badchecksum" => r with { PoisonMode = FakePoisonMode.BadChecksum, RequiresTcpTimestamps = false },
                        "md5" or "md5sig" or "badmd5sig" => r with { PoisonMode = FakePoisonMode.BadMd5Sig, RequiresTcpTimestamps = false },
                        "hybrid" or "hybridttlmd5" => r with { PoisonMode = FakePoisonMode.HybridTtlMd5, RequiresTcpTimestamps = false },
                        "badack" or "badackonly" or "ack" => r with { PoisonMode = FakePoisonMode.BadAckOnly, RequiresTcpTimestamps = false },
                        "hybridts" or "hybridtsmd5" => r with { PoisonMode = FakePoisonMode.HybridTsMd5, RequiresTcpTimestamps = false },
                        "hybridack" or "hybridackttl" or "hybridbadackautottl" => r with { PoisonMode = FakePoisonMode.HybridBadAckAutoTtl, RequiresTcpTimestamps = false },
                        _ => r
                    };
                    break;

                case "split":
                    r = val.ToLowerInvariant() switch
                    {
                        "none" => r with { SplitMode = TcpSplitMode.None },
                        "multisplit" => r with { SplitMode = TcpSplitMode.MultiSplit },
                        "disorder" => r with { SplitMode = TcpSplitMode.Disorder },
                        "seqovl" or "seqoverlap" => r with { SplitMode = TcpSplitMode.SeqOverlap },
                        "hostfakesplit" or "hostfake" => r with { SplitMode = TcpSplitMode.HostFakeSplit },
                        "micro" or "microdisorder" => r with { SplitMode = TcpSplitMode.MicroDisorder },
                        "fakedisorder" => r with { SplitMode = TcpSplitMode.FakeDisorder },
                        "hostfakedisorder" => r with { SplitMode = TcpSplitMode.HostFakeDisorder },
                        _ => r
                    };
                    break;

                case "sni":
                    r = r with { FakeTlsSni = SyntheticPackets.ResolveWhiteSni(val) };
                    break;

                case "repeats":
                    if (int.TryParse(val, out int rep))
                        r = r with { FakeRepeats = Math.Clamp(rep, 1, 16) };
                    break;

                case "ttl":
                    if (byte.TryParse(val, out byte ttl))
                        r = r with { FakeTtl = Math.Clamp(ttl, (byte)2, (byte)12) };
                    break;

                case "stun":
                    r = r with { SendFakeStun = val.Equals("true", StringComparison.OrdinalIgnoreCase) || val == "1" };
                    break;

                case "zero4":
                    r = r with { SendFakeZero4 = val.Equals("true", StringComparison.OrdinalIgnoreCase) || val == "1" };
                    break;

                case "tlsrec":
                    if (int.TryParse(val, out int recCount) && recCount >= 2)
                        r = r with { SplitTlsRecord = true, TlsRecordSplitCount = Math.Clamp(recCount, 2, 4) };
                    else
                        r = r with { SplitTlsRecord = val.Equals("true", StringComparison.OrdinalIgnoreCase) || val == "1", TlsRecordSplitCount = 2 };
                    break;

                case "multisni":
                    r = r with { RotateWhiteSni = val.Equals("true", StringComparison.OrdinalIgnoreCase) || val == "1" };
                    break;

                case "seqovl":
                    if (int.TryParse(val, out int ovl))
                        r = r with { SeqOverlapBytes = Math.Clamp(ovl, 64, 680) };
                    break;
            }
        }

        return r;
    }

    private sealed record BuiltInPreset(StrategyInfo Info, IReadOnlyList<NativeDesyncRecipe> Recipes);

    private static readonly IReadOnlyList<BuiltInPreset> BuiltInPresets = CreateBuiltInPresets();

    private static IReadOnlyList<BuiltInPreset> CreateBuiltInPresets()
    {
        var r = OrchestratorBuilder.BuiltInRecipes.ToDictionary(x => x.Id, x => x.NativeRecipe);

        return
        [
            // 1. Auto-Pilot Full (16 Universal Zero-Overhead Recipes)
            new(new StrategyInfo
            {
                Id = "nebula-smart-circular",
                Name = "Nebula Auto-Pilot (16 универсальных рецептов)",
                Description = "Самообучающееся zero-overhead кольцо из 16 ортогональных рецептов (BadTS, MD5Sig, Hybrid TS+MD5, Exact-Seq BadAck, FakeDisorder, HostFakeDisorder, MicroDisorder, Multi-SNI 8×) + 100% скорость загрузок.",
                Category = "Умные",
                RawArguments = "adaptive=true recipes=universal-16",
                IsRecommended = true, IsSmartOrchestrator = true, UsesTcpTimestamps = true, SortOrder = 1
            },
            OrchestratorBuilder.DefaultUniversalRecipeIds.Select(id => r[id]).ToList()),

            // 2. Auto-Pilot Lite (6 Orthogonal Universal Champions)
            new(new StrategyInfo
            {
                Id = "nebula-smart-lite",
                Name = "Nebula Auto-Pilot Lite (6 быстрых универсальных)",
                Description = "Компактное адаптивное кольцо из 6 ортогональных универсальных рецептов для мгновенного подбора за 1–2 сбоя.",
                Category = "Умные",
                RawArguments = "adaptive=true recipes=compact-6",
                IsRecommended = true, IsSmartOrchestrator = true, UsesTcpTimestamps = true, SortOrder = 2
            },
            OrchestratorBuilder.CompactUniversalRecipeIds.Select(id => r[id]).ToList()),

            // 3. Nebula Universal V3
            new(new StrategyInfo
            {
                Id = "nebula-universal-v14",
                Name = "Nebula Universal V3 (Sferum + Disorder)",
                Description = "Флагманский статический профиль для РФ: Fake TLS 1.3 (Sferum) + обратный Disorder + QUIC v2 + YouTube 4K + GameFilter. 100% совместим со всеми роутерами.",
                Category = "Nebula",
                RawArguments = "poison=badts split=disorder sni=www.sferum.ru repeats=6",
                IsRecommended = true, UsesTcpTimestamps = true, SortOrder = 3
            },
            [r["alt11-sferum"]]),

            // 4. Nebula Anti-TSPU (No Timestamps)
            new(new StrategyInfo
            {
                Id = "nebula-anti-tspu-nots",
                Name = "Nebula Anti-TSPU (Без TCP Timestamps)",
                Description = "Для операторов и роутеров, где tcp_ts не работает: Zero4 + BadSeq/BadAck + тройной MultiSplit по SNI.",
                Category = "Nebula",
                RawArguments = "poison=badseq split=multisplit sni=www.google.com repeats=6 zero4=true",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 4
            },
            [r["youtube-zero4"]]),

            // 5. Nebula Gaming Ultra
            new(new StrategyInfo
            {
                Id = "nebula-gaming-ultra",
                Name = "Nebula Gaming Ultra (Низкий пинг + Текстуры)",
                Description = "Оптимизирован под Roblox, VRChat, Steam, Discord Voice и игровые CDN: быстрый SteamStatic Fake + MultiSplit + UDP/TCP GameFilter.",
                Category = "Nebula",
                RawArguments = "poison=badts split=multisplit sni=steamstatic.com repeats=5 stun=true",
                IsRecommended = true, UsesTcpTimestamps = true, SortOrder = 5
            },
            [r["alt11-sferum"] with { Id = "nebula-gaming-ultra", FakeTlsSni = "steamstatic.com", SplitMode = TcpSplitMode.MultiSplit, FakeRepeats = 5 }]),

            // 6. Nebula YouTube 4K Max
            new(new StrategyInfo
            {
                Id = "nebula-youtube-4k",
                Name = "Nebula YouTube 4K Max",
                Description = "Усиленный пробив YouTube и googlevideo.com: Fake Google TLS + обратный Disorder + QUIC v2 + Window Clamp.",
                Category = "Nebula",
                RawArguments = "poison=badts split=disorder sni=www.google.com repeats=8",
                IsRecommended = true, UsesTcpTimestamps = true, SortOrder = 6
            },
            [r["google-disorder"] with { Id = "nebula-youtube-4k", FakeRepeats = 8 }]),

            // 7. Nebula Discord All-in-One
            new(new StrategyInfo
            {
                Id = "nebula-discord-aio",
                Name = "Nebula Discord All-in-One (MD5Sig + TLS Split)",
                Description = "Усиленный профиль под Discord, Discord CDN и Cloudflare: TCP MD5Sig Fake + TLS Record Split + Disorder + голос UDP/STUN.",
                Category = "Nebula",
                RawArguments = "poison=md5sig split=disorder tlsrec=1 sni=www.sferum.ru repeats=6",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 7
            },
            [r["md5sig-sferum"] with { Id = "nebula-discord-aio", SplitTlsRecord = true, FakeRepeats = 6 }]),

            // 8. Nebula Stealth (White SNI РФ)
            new(new StrategyInfo
            {
                Id = "nebula-stealth-white",
                Name = "Nebula Stealth (Белый SNI РФ + AutoTTL)",
                Description = "Маскировка под разрешённые российские SNI (max.ru) с авторасчётом TTL — отлично для мобильных сетей (МТС, МегаФон, Т2, Билайн).",
                Category = "Nebula",
                RawArguments = "poison=autottl split=seqoverlap sni=max.ru repeats=8 ttl=4",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 8
            },
            [r["white-sni-max"]]),

            // 9. SoundCloud & Music Boost
            new(new StrategyInfo
            {
                Id = "nebula-music-cdn",
                Name = "SoundCloud & Music CDN (Disorder + BadSeq)",
                Description = "Заточен под SoundCloud (sndcdn.com), Spotify и Cloudflare/Fastly аудио-стримы: BadSeq + Disorder без потерь пакетов.",
                Category = "Рекомендуемые",
                RawArguments = "poison=badseq split=disorder sni=4pda.to repeats=6",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 9
            },
            [r["badseq-no-ts"]]),

            // 10. Classic Low-TTL (TTL=4)
            new(new StrategyInfo
            {
                Id = "nebula-lowttl-4",
                Name = "Low-TTL 4 + Disorder (Классика)",
                Description = "Фейковый пакет с TTL=4 отсекается сразу за ТСПУ + обратный порядок сегментов. Не требует tcp_ts.",
                Category = "Рекомендуемые",
                RawArguments = "poison=lowttl split=disorder sni=5ka.ru repeats=6 ttl=4 stun=true",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 10
            },
            [r["fakedsplit-aggressive"]]),

            // 11. BadChecksum + MultiSplit
            new(new StrategyInfo
            {
                Id = "nebula-badsum-split",
                Name = "BadChecksum + MidSLD Split",
                Description = "Классическая подмена с битой TCP-суммой + разбиение ровно посередине домена.",
                Category = "Fake TLS",
                RawArguments = "poison=badsum split=multisplit sni=www.google.com repeats=6",
                IsRecommended = false, UsesTcpTimestamps = false, SortOrder = 11
            },
            [r["fake-tls-rnd"]]),

            // 12. Pure Disorder (Minimal Overhead)
            new(new StrategyInfo
            {
                Id = "nebula-pure-disorder",
                Name = "Чистый Disorder (без фейков)",
                Description = "Только обратная сегментация ClientHello без отправки фейковых пакетов — минимальный трафик и пинг.",
                Category = "Simple Fake",
                RawArguments = "poison=badseq split=disorder repeats=1",
                IsRecommended = false, UsesTcpTimestamps = false, SortOrder = 12
            },
            [r["google-disorder"] with { Id = "nebula-pure-disorder", SendFakeTls = false, SendFakeStun = false, RequiresTcpTimestamps = false, QuicFakeRepeats = 2 }]),

            // 13. Pure MultiSplit (3-way SNI split)
            new(new StrategyInfo
            {
                Id = "nebula-pure-multisplit",
                Name = "Тройной MultiSplit SNI (Лёгкий)",
                Description = "Разрезает ClientHello в трёх точках по границам домена — работает у провайдеров без сборки фрагментов.",
                Category = "Simple Fake",
                RawArguments = "poison=badseq split=multisplit repeats=1",
                IsRecommended = false, UsesTcpTimestamps = false, SortOrder = 13
            },
            [r["youtube-zero4"] with { Id = "nebula-pure-multisplit", SendFakeTls = false, SendFakeZero4 = false, QuicFakeRepeats = 2 }]),

            // 14. AutoTTL + HostFakeSplit
            new(new StrategyInfo
            {
                Id = "nebula-autottl-hostfake",
                Name = "AutoTTL + HostFakeSplit (Sferum)",
                Description = "Комбинирует динамический AutoTTL с разрывом и инъекцией www.sferum.ru в середину SNI.",
                Category = "Fake TLS",
                RawArguments = "poison=autottl split=hostfakesplit sni=www.sferum.ru repeats=6 ttl=5",
                IsRecommended = false, UsesTcpTimestamps = false, SortOrder = 14
            },
            [r["hostfakesplit"] with { Id = "nebula-autottl-hostfake", PoisonMode = FakePoisonMode.AutoTtl, FakeTlsSni = "www.sferum.ru", RequiresTcpTimestamps = false }]),

            // 15. Aggressive Double-Fake (STUN + Zero4 + Sferum + Disorder)
            new(new StrategyInfo
            {
                Id = "nebula-fortress-max",
                Name = "Nebula Fortress Max (Усиленный ТСПУ)",
                Description = "Максимальная плотность: STUN + Zero4 + 10× Fake TLS (Sferum) + Disorder + QUIC v2 + UDP Padding.",
                Category = "Альтернативные",
                RawArguments = "poison=badseq split=disorder sni=www.sferum.ru repeats=10 stun=true zero4=true",
                IsRecommended = false, UsesTcpTimestamps = false, SortOrder = 15
            },
            [r["youtube-zero4"] with { Id = "nebula-fortress-max", SendFakeStun = true, SendFakeZero4 = true, FakeTlsSni = "www.sferum.ru", FakeRepeats = 10, SplitMode = TcpSplitMode.Disorder, QuicFakeRepeats = 8 }]),

            // 16. Low-TTL 3 (Short Hop Mobile)
            new(new StrategyInfo
            {
                Id = "nebula-lowttl-3-mobile",
                Name = "Low-TTL 3 (Короткий хоп / 4G-5G)",
                Description = "Очень короткий TTL=3 для мобильных операторов, где ТСПУ стоит в 1–2 хопах от абонента.",
                Category = "Альтернативные",
                RawArguments = "poison=lowttl split=disorder sni=max.ru repeats=6 ttl=3",
                IsRecommended = false, UsesTcpTimestamps = false, SortOrder = 16
            },
            [r["white-sni-max"] with { Id = "nebula-lowttl-3-mobile", PoisonMode = FakePoisonMode.LowTtl, FakeTtl = 3, FakeRepeats = 6 }]),

            // 17. Reserve: 3x TLS Record Split + MD5Sig + Disorder
            new(new StrategyInfo
            {
                Id = "nebula-reserve-tlsrec3",
                Name = "Резерв: 3× TLS Record Split + MD5Sig",
                Description = "Запасной бронебойный профиль против усиленного stateful ТСПУ: режет ClientHello на 3 валидные TLS-записи (+10 Б) + TCP MD5Sig + ротация 4 белых SNI + Disorder.",
                Category = "Резерв ТСПУ+",
                RawArguments = "poison=md5sig split=disorder tlsrec=3 multisni=1 repeats=6",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 17
            },
            [r["tlsrec3-md5-disorder"]]),

            // 18. Reserve: Hybrid AutoTTL + MD5Sig + MicroDisorder
            new(new StrategyInfo
            {
                Id = "nebula-reserve-hybrid-micro",
                Name = "Резерв: Hybrid AutoTTL+MD5Sig + MicroDisorder",
                Description = "Двойное отравление (AutoTTL + MD5Sig) + нарезка SNI на 2-3 байтные микро-сегменты в обратном порядке. Выживает даже если провайдер режет Timestamps и TCP-опции.",
                Category = "Резерв ТСПУ+",
                RawArguments = "poison=hybrid split=microdisorder multisni=1 repeats=8",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 18
            },
            [r["hybrid-ttl-md5-micro"]]),

            // 19. Reserve: Multi-SNI 8x White Rotation + Zero4 + AutoTTL
            new(new StrategyInfo
            {
                Id = "nebula-reserve-multisni",
                Name = "Резерв: Multi-SNI (8 РФ доменов) + Zero4 + AutoTTL",
                Description = "Запасной профиль на случай блокировки одного белого SNI: чередует 8 РФ доменов (sferum, max, 5ka, yandex, vk, ozon, rutube, google) в одной пачке + Zero4 + AutoTTL + Disorder.",
                Category = "Резерв ТСПУ+",
                RawArguments = "poison=autottl split=disorder multisni=1 zero4=true repeats=8",
                IsRecommended = false, UsesTcpTimestamps = false, SortOrder = 19
            },
            [r["multisni-autottl-split"]]),

            // 20. Universal: Exact-Seq BadAck + 8x White SNI + Disorder
            new(new StrategyInfo
            {
                Id = "nebula-universal-badack",
                Name = "Nebula Universal BadAck (Точный Seq=S + 8× SNI)",
                Description = "Универсальный профиль без зависимости от TTL и Timestamps: точный Seq=S (ТСПУ принимает фейк) + ACK вне окна (сервер тихо отбрасывает) + 8× РФ SNI + Disorder.",
                Category = "Nebula",
                RawArguments = "poison=badack split=disorder multisni=1 repeats=6",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 20
            },
            [r["universal-badack-disorder"]]),

            // 21. Universal: FakeDisorder (Tail -> Fake -> Head) + AutoTTL
            new(new StrategyInfo
            {
                Id = "nebula-universal-fakedisorder",
                Name = "Nebula Universal FakeDisorder (Tail→Fake→Head)",
                Description = "Вставляет белый AutoTTL-фейк между обратным хвостом и головой ClientHello — обманывает буферизующий stateful ТСПУ с нулевым оверхедом на загрузки.",
                Category = "Nebula",
                RawArguments = "poison=autottl split=fakedisorder multisni=1 repeats=6",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 21
            },
            [r["universal-fakedisorder-autottl"]]),

            // 22. Universal: Hybrid TS+MD5Sig + 8x White SNI
            new(new StrategyInfo
            {
                Id = "nebula-universal-hybrid-ts-md5",
                Name = "Nebula Universal Hybrid (TS+MD5Sig + 8× SNI)",
                Description = "Двойная защита BadTimestamp + TCP Option 19 MD5Sig с ротацией 8 белых SNI + обратный Disorder. Работает на любых маршрутах и провайдерах.",
                Category = "Nebula",
                RawArguments = "poison=hybridts split=disorder multisni=1 repeats=6",
                IsRecommended = true, UsesTcpTimestamps = false, SortOrder = 22
            },
            [r["universal-hybrid-ts-md5"]])
        ];
    }
}
