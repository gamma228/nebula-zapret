using System.Text;
using System.Text.RegularExpressions;
using Nebula.Core.Models;

namespace Nebula.Core.Engine;

/// <summary>Описание стратегии обхода DPI для Zapret 2 (winws2).</summary>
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

/// <summary>Собранная команда запуска winws2.exe.</summary>
public sealed record CompiledStrategy(
    StrategyInfo Strategy,
    string ExecutablePath,
    string WorkingDirectory,
    IReadOnlyList<string> Arguments,
    string CommandPreview);

/// <summary>Доступный пакетный блоб подделки (из blobs.lua).</summary>
public sealed record BlobOption(string Id, string Label)
{
    public override string ToString() => Label;
}

/// <summary>
/// Загружает 8 фирменных пресетов Nebula (включая умный адаптивный оркестратор Nebula),
/// 24 стратегии Flowseal 2.0.0 и пользовательские стратегии. Компилирует аргументы winws2.exe
/// с учётом GameFilter, YouTube WS, Fake SNI/QUIC переопределений, повторов и доп. флагов.
/// </summary>
public sealed class StrategyCatalog
{
    public static IReadOnlyList<BlobOption> TlsFakeBlobOptions { get; } =
    [
        new("default", "Как в пресете (по умолчанию)"),
        new("tls_sferum", "Sferum (www.sferum.ru) — РФ белый SNI"),
        new("tls_google", "Google v1 (www.google.com)"),
        new("tls_google2", "Google v2 (717 Б)"),
        new("tls_google3", "Google v3 (600 Б)"),
        new("tls_4pda", "4PDA (4pda.to)"),
        new("tls_onetrust", "Max.ru (max.ru)"),
        new("tls_5ka", "5ka.ru"),
        new("tls_awswaf", "AWS WAF (awswaf.com)"),
        new("tls_steamstatic", "Steam Static (steamstatic.com)"),
        new("tls_steam_chat", "Steam Chat (steam-chat.com)"),
        new("tls_teamspeak", "TeamSpeak (teamspeak.com)"),
        new("tls_sochi_park", "Sochi Park")
    ];

    public static IReadOnlyList<BlobOption> QuicFakeBlobOptions { get; } =
    [
        new("default", "Как в пресете (по умолчанию)"),
        new("quic_google2", "Google QUIC v1 (1250 Б)"),
        new("quic_google3", "Google QUIC GREASE (1200 Б)"),
        new("quic_google", "Google QUIC базовый"),
        new("quic_4pda", "4PDA QUIC"),
        new("quic_5ka", "5ka.ru QUIC"),
        new("quic_lemana", "Lemana Pro QUIC"),
        new("quic_rutube", "RuTube QUIC"),
        new("quic_steamstatic", "Steam Static QUIC"),
        new("quic_steam_chat", "Steam Chat QUIC"),
        new("quic_steamcomm", "Steam Community QUIC"),
        new("quic_tencent", "Tencent QUIC")
    ];

    private static readonly Dictionary<string, (string Name, string Desc, string Category, bool Recommended, int Order)> CuratedMetadata =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["general (ALT11)"] = (
                "Nebula ALT11 (Классика)",
                "Проверенный баланс: STUN2 + Sferum + multisplit + Discord Voice + GameFilter.",
                "Рекомендуемые", true, 20),
            ["general (FAKE TLS AUTO)"] = (
                "Fake TLS Auto",
                "Автоматический подбор поддельных TLS-приветствий и hostfakesplit. Отлично помогает при жёстком DPI на YouTube.",
                "Рекомендуемые", true, 21),
            ["general (SIMPLE FAKE)"] = (
                "Simple Fake",
                "Лёгкая и быстрая стратегия с минимальным числом пакетов. Подходит для провайдеров без жёсткой фильтрации.",
                "Рекомендуемые", true, 22),
            ["general (ALT)"] = (
                "ALT Базовая",
                "Классическая альтернативная схема multisplit/fake для Discord, YouTube и Cloudflare.",
                "Рекомендуемые", true, 23),
            ["general (ALT13)"] = (
                "ALT13 (Усиленная)",
                "Усиленный обход с расширенной сегментацией и повторами fake-пакетов для сложных операторов.",
                "Рекомендуемые", true, 24),
            ["general (EXP)"] = (
                "Experimental (EXP)",
                "Экспериментальный профиль с новыми Lua-приёмами Zapret 2 (включая QUIC upgrade).",
                "Рекомендуемые", true, 25),
            ["general"] = (
                "General (Стандарт)",
                "Базовый универсальный профиль без агрессивных модификаций.",
                "Стандартные", false, 40),
            ["general (FAKE TLS AUTO ALT)"] = (
                "Fake TLS Auto ALT",
                "Альтернативный вариант Fake TLS Auto с изменённым шаблоном SNI.",
                "Fake TLS", false, 50),
            ["general (FAKE TLS AUTO ALT2)"] = (
                "Fake TLS Auto ALT2",
                "Второй вариант Fake TLS Auto с другим смещением разбиения.",
                "Fake TLS", false, 51),
            ["general (FAKE TLS AUTO ALT3)"] = (
                "Fake TLS Auto ALT3",
                "Третий вариант Fake TLS Auto для нестандартного ТСПУ.",
                "Fake TLS", false, 52),
            ["general (FAKE TLS AUTO ALT4)"] = (
                "Fake TLS Auto ALT4",
                "Четвёртый вариант Fake TLS Auto.",
                "Fake TLS", false, 53),
            ["general (SIMPLE FAKE ALT)"] = (
                "Simple Fake ALT",
                "Альтернативный лёгкий профиль без сложных цепочек.",
                "Simple Fake", false, 60),
            ["general (SIMPLE FAKE ALT2)"] = (
                "Simple Fake ALT2",
                "Второй вариант лёгкого профиля Simple Fake.",
                "Simple Fake", false, 61)
        };

    private readonly NebulaPaths _paths;

    public StrategyCatalog(NebulaPaths paths)
    {
        _paths = paths;
    }

    /// <summary>Загружает все доступные стратегии (8 фирменных Nebula + 24 Flowseal 2.0 + пользовательские).</summary>
    public IReadOnlyList<StrategyInfo> LoadAll(IEnumerable<CustomStrategyDefinition>? customStrategies = null)
    {
        var list = new List<StrategyInfo>();

        // 1. 8 фирменных пресетов Nebula (включая адаптивные умные оркестраторы)
        list.AddRange(BuildNebulaSignaturePresets());

        // 2. 24 базовые стратегии из engine\strategies\*.bat
        if (Directory.Exists(_paths.StrategiesDir))
        {
            foreach (var file in Directory.EnumerateFiles(_paths.StrategiesDir, "*.bat"))
            {
                var parsed = ParseBatStrategyFile(file);
                if (parsed is not null)
                    list.Add(parsed);
            }
        }

        // 3. Пользовательские стратегии
        if (customStrategies is not null)
        {
            int idx = 0;
            foreach (var custom in customStrategies)
            {
                if (string.IsNullOrWhiteSpace(custom.RawArguments))
                    continue;

                list.Add(new StrategyInfo
                {
                    Id = custom.Id,
                    Name = custom.Name,
                    Description = string.IsNullOrWhiteSpace(custom.Description)
                        ? "Пользовательская стратегия Zapret 2."
                        : custom.Description,
                    Category = "Свои",
                    RawArguments = custom.RawArguments.Trim(),
                    IsCustom = true,
                    IsSmartOrchestrator = custom.RawArguments.Contains("nebula_orchestrator", StringComparison.OrdinalIgnoreCase)
                        || custom.RawArguments.Contains("circular", StringComparison.OrdinalIgnoreCase),
                    UsesTcpTimestamps = custom.RawArguments.Contains("tcp_ts=", StringComparison.OrdinalIgnoreCase),
                    SortOrder = 200 + idx++
                });
            }
        }

        return list
            .OrderBy(s => s.SortOrder)
            .ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>Фирменные пресеты Nebula с адаптивным оркестратором, QUIC v2, YouTube 4K и белыми SNI.</summary>
    private static IReadOnlyList<StrategyInfo> BuildNebulaSignaturePresets()
    {
        const string CommonHeader =
            "--wf-tcp-out=80,443,2053,2083,2087,2096,8443,%GameFilterTCP% " +
            "--wf-udp-out=443,19294-19344,50000-50100,%GameFilterUDP% %YoutubeWSOptions% " +
            "--blob=zero4:0x00000000 " +
            "--lua-init=@\"%LUA%blobs.lua\" " +
            "--lua-init=@\"%LUA%zapret-lib.lua\" " +
            "--lua-init=@\"%LUA%zapret-antidpi.lua\" ";

        const string Templates =
            "--template=i --ipset-exclude=\"%LISTS%ipset-exclude.txt\" --ipset-exclude=\"%LISTS%ipset-exclude-user.txt\" --new " +
            "--template=h --hostlist-exclude=\"%LISTS%list-exclude.txt\" --hostlist-exclude=\"%LISTS%list-exclude-user.txt\" --import=i --new %YoutubeWSProfile% ";

        const string DiscordSections =
            "--name=\"Discord Voice\" --filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6 --new " +
            "--name=\"Discord Media\" --filter-tcp=2053,2083,2087,2096,8443 --hostlist-domains=discord.media --payload=tls_client_hello --lua-desync=fake:blob=tls_google:tcp_ts=-600000:repeats=8 --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google --new ";

        const string GameFilterSections =
            "--name=\"GameFilter TCP\" --filter-tcp=%GameFilterTCP% --ipset=\"%LISTS%ipset-all.txt\" --import=i --out-range=-n4 --payload=tls_client_hello --lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=8 --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=8 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --payload=http_req --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=8 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --payload=unknown --lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=8:payload=all --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=8:payload=all --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum:payload=all --new " +
            "--name=\"GameFilter UDP\" --filter-udp=%GameFilterUDP% --ipset=\"%LISTS%ipset-all.txt\" --import=i --out-range=-n4 --payload=all --lua-desync=fake:blob=ACTIVE_GAME:repeats=10:payload=all";

        const string AutoPilotTcpStrategies =
            "--payload=tls_client_hello " +
            "--lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=6:strategy=1 --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=6:strategy=1 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum:strategy=1 " +
            "--lua-desync=fake:blob=tls_google:tcp_ts=-600000:repeats=6:strategy=2 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero:strategy=2 " +
            "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000:ip_id=zero:strategy=3 " +
            "--lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=6:strategy=4 --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5:strategy=4 --lua-desync=multisplit:pos=sld,sld+3,endhost-1:seqovl=600:seqovl_pattern=tls_google3:ip_id=zero:strategy=4 " +
            "--lua-desync=fake:blob=tls_4pda:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=6:strategy=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero:strategy=5 " +
            "--payload=http_req " +
            "--lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=4:strategy=1 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum:strategy=1 " +
            "--lua-desync=multidisorder:pos=method+2,midsld:strategy=2 " +
            "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000:strategy=3 " +
            "--lua-desync=multisplit:pos=method+2:strategy=4 " +
            "--lua-desync=multidisorder:pos=method+2:strategy=5 ";

        const string AutoPilotQuicStrategies =
            "--lua-desync=fake:blob=quic_google2:repeats=4:strategy=1 --lua-desync=udplen:increment=32:min=1200:max=1300:strategy=1 " +
            "--lua-desync=quic_upgrade:strategy=2 --lua-desync=fake:blob=quic_google3:repeats=6:strategy=2 " +
            "--lua-desync=fake:blob=quic_4pda:repeats=6:strategy=3 ";

        return
        [
            // 1. Nebula Auto-Pilot Full
            new StrategyInfo
            {
                Id = "nebula-smart-circular",
                Name = "Nebula Auto-Pilot (Умный оркестратор)",
                Description = "Фирменный самообучающийся оркестратор Nebula (nebula-core.lua): раздельный обход доменов и IPSet + 5 рецептов + CDN-группировка + быстрый RST.",
                Category = "Умные",
                IsRecommended = true,
                IsSmartOrchestrator = true,
                UsesTcpTimestamps = true,
                SortOrder = 1,
                RawArguments =
                    "--wf-tcp-out=80,443,2053,2083,2087,2096,8443,%GameFilterTCP% --wf-tcp-in=80,443 " +
                    "--wf-udp-out=443,19294-19344,50000-50100,%GameFilterUDP% --wf-udp-in=443 %YoutubeWSOptions% " +
                    "--ctrack-disable=0 --ipcache-hostname=1 --ipcache-lifetime=8400 --blob=zero4:0x00000000 " +
                    "--lua-init=@\"%LUA%blobs.lua\" --lua-init=@\"%LUA%zapret-lib.lua\" --lua-init=@\"%LUA%zapret-antidpi.lua\" --lua-init=@\"%LUA%zapret-auto.lua\" --lua-init=@\"%LUA%nebula-core.lua\" --lua-init=@\"%LUA%quic-upgrade.lua\" " +
                    Templates + DiscordSections +
                    "--name=\"Nebula Auto-Pilot Domain TCP\" --filter-tcp=80,443,8443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --in-range=-s34228 " +
                    "--lua-desync=nebula_orchestrator:fails=3:time=60:retrans=3:inseq=4096:maxseq=32768:reset:hostkey=nebula_hostkey:key=nb_tcp " +
                    AutoPilotTcpStrategies + "--new " +
                    "--name=\"Nebula Auto-Pilot IP TCP\" --filter-tcp=80,443,8443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --in-range=-s34228 " +
                    "--lua-desync=nebula_orchestrator:fails=3:time=60:retrans=3:inseq=4096:maxseq=32768:reset:hostkey=nebula_hostkey:key=nb_ip_tcp " +
                    AutoPilotTcpStrategies + "--new " +
                    "--name=\"Nebula Auto-Pilot Domain QUIC\" --filter-udp=443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --payload=quic_initial " +
                    "--lua-desync=nebula_orchestrator:fails=3:time=60:udp_out=4:udp_in=1:hostkey=nebula_hostkey:key=nb_udp " +
                    AutoPilotQuicStrategies + "--new " +
                    "--name=\"Nebula Auto-Pilot IP QUIC\" --filter-udp=443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=quic_initial " +
                    "--lua-desync=nebula_orchestrator:fails=3:time=60:udp_out=4:udp_in=1:hostkey=nebula_hostkey:key=nb_ip_udp " +
                    AutoPilotQuicStrategies + "--new " +
                    GameFilterSections
            },

            // 2. Nebula Auto-Pilot Lite
            new StrategyInfo
            {
                Id = "nebula-smart-lite",
                Name = "Nebula Auto-Pilot Lite (Быстрый)",
                Description = "Облегчённый умный оркестратор Nebula на 3 быстрые стратегии для доменов и IPSet с минимальной нагрузкой на CPU.",
                Category = "Умные",
                IsRecommended = true,
                IsSmartOrchestrator = true,
                UsesTcpTimestamps = true,
                SortOrder = 2,
                RawArguments =
                    "--wf-tcp-out=80,443,2053,2083,2087,2096,8443,%GameFilterTCP% --wf-tcp-in=80,443 " +
                    "--wf-udp-out=443,19294-19344,50000-50100,%GameFilterUDP% %YoutubeWSOptions% " +
                    "--ctrack-disable=0 --ipcache-hostname=1 --blob=zero4:0x00000000 " +
                    "--lua-init=@\"%LUA%blobs.lua\" --lua-init=@\"%LUA%zapret-lib.lua\" --lua-init=@\"%LUA%zapret-antidpi.lua\" --lua-init=@\"%LUA%zapret-auto.lua\" --lua-init=@\"%LUA%nebula-core.lua\" " +
                    Templates + DiscordSections +
                    "--name=\"Nebula Lite Domain TCP\" --filter-tcp=80,443,8443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --in-range=-s34228 " +
                    "--lua-desync=nebula_orchestrator:fails=2:time=45:retrans=2:reset:hostkey=nebula_hostkey:key=nb_lite " +
                    "--payload=tls_client_hello " +
                    "--lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=5:strategy=1 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum:strategy=1 " +
                    "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000:ip_id=zero:strategy=2 " +
                    "--lua-desync=fake:blob=tls_4pda:tcp_seq=-10000:tcp_ack=-66000:repeats=5:strategy=3 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero:strategy=3 " +
                    "--payload=http_req " +
                    "--lua-desync=multisplit:pos=method+2:strategy=1 --lua-desync=hostfakesplit:host=www.google.com:strategy=2 --lua-desync=multidisorder:pos=method+2:strategy=3 --new " +
                    "--name=\"Nebula Lite IP TLS\" --filter-tcp=80,443,8443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=6 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --new " +
                    "--name=\"Domain QUIC\" --filter-udp=443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google2:repeats=5 --new " +
                    "--name=\"IP QUIC\" --filter-udp=443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=8 --new " +
                    GameFilterSections
            },

            // 3. Nebula Universal V14
            new StrategyInfo
            {
                Id = "nebula-universal-v14",
                Name = "Nebula Universal V14 (YT + Discord + QUIC v2)",
                Description = "Флагманский статический пресет: YouTube WS + QUIC Upgrade v2 + усиленный Discord Voice/Media + ALT11 + GameFilter.",
                Category = "Nebula",
                IsRecommended = true,
                UsesTcpTimestamps = true,
                SortOrder = 3,
                RawArguments =
                    CommonHeader + "--lua-init=@\"%LUA%quic-upgrade.lua\" " + Templates +
                    "--name=\"Domain Quic V2\" --filter-udp=443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google2:repeats=4 --lua-desync=quic_upgrade --lua-desync=udplen:increment=32:min=1200:max=1300 --new " +
                    DiscordSections +
                    "--name=\"Youtube\" --filter-tcp=443 --hostlist=\"%LISTS%list-google.txt\" --payload=tls_client_hello --lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=7 --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=6 --lua-desync=multisplit:pos=sld,sld+3,endhost-1:seqovl=600:seqovl_pattern=tls_google3:ip_id=zero --new " +
                    "--name=\"Domain TLS\" --filter-tcp=80,443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=8 --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=8 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --payload=http_req --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=6 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --new " +
                    "--name=\"IP Quic\" --filter-udp=443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=10 --new " +
                    "--name=\"IP TLS\" --filter-tcp=80,443,8443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=8 --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=8 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --new " +
                    GameFilterSections
            },

            // 4. Nebula Anti-TSPU (No Timestamps)
            new StrategyInfo
            {
                Id = "nebula-anti-tspu-nots",
                Name = "Nebula Anti-TSPU (Без TCP Timestamps)",
                Description = "Для операторов и роутеров, где tcp_ts не работает: чистый badseq + badack + multidisorder + rnd TLS.",
                Category = "Nebula",
                IsRecommended = true,
                UsesTcpTimestamps = false,
                SortOrder = 4,
                RawArguments =
                    CommonHeader + Templates + DiscordSections.Replace(":tcp_ts=-600000", ":tcp_seq=-10000:tcp_ack=-66000") +
                    "--name=\"Domain Quic\" --filter-udp=443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google2:repeats=6 --new " +
                    "--name=\"IP Quic\" --filter-udp=443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=10 --new " +
                    "--name=\"Youtube BadSeq\" --filter-tcp=443 --hostlist=\"%LISTS%list-google.txt\" --payload=tls_client_hello --lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=7 --lua-desync=fake:blob=tls_google2:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=6 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero --new " +
                    "--name=\"Domain TLS BadSeq\" --filter-tcp=80,443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=tls_4pda:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=7 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero --payload=http_req --lua-desync=multidisorder:pos=method+2 --new " +
                    "--name=\"IP TLS BadSeq\" --filter-tcp=80,443,8443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=tls_4pda:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=7 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero --new " +
                    GameFilterSections.Replace(":tcp_ts=-600000", ":tcp_seq=-10000:tcp_ack=-66000")
            },

            // 5. Nebula Gaming Ultra (Low Ping)
            new StrategyInfo
            {
                Id = "nebula-gaming-ultra",
                Name = "Nebula Gaming Ultra (Низкий пинг)",
                Description = "Оптимизирован для онлайн-игр, текстур/аудио CDN, Discord Voice и Roblox/Steam: минимальный overhead + полный обход IPSet.",
                Category = "Nebula",
                IsRecommended = true,
                UsesTcpTimestamps = true,
                SortOrder = 5,
                RawArguments =
                    CommonHeader + Templates + DiscordSections +
                    "--name=\"Gaming & General TLS\" --filter-tcp=80,443,8443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=tls_steamstatic:tcp_ts=-600000:repeats=6 --lua-desync=multisplit:pos=1,midsld --payload=http_req --lua-desync=multisplit:pos=method+2 --new " +
                    "--name=\"Gaming IP TLS\" --filter-tcp=80,443,8443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=6 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --new " +
                    "--name=\"Gaming Domain QUIC\" --filter-udp=443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_steamstatic:repeats=5 --new " +
                    "--name=\"Gaming IP QUIC\" --filter-udp=443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=8 --new " +
                    "--name=\"GameFilter TCP Fast\" --filter-tcp=%GameFilterTCP% --ipset=\"%LISTS%ipset-all.txt\" --import=i --out-range=-n4 --payload=tls_client_hello --lua-desync=fake:blob=tls_steamstatic:tcp_ts=-600000:repeats=6 --lua-desync=multisplit:pos=1,midsld --payload=http_req --lua-desync=multisplit:pos=method+2 --payload=unknown --lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=6:payload=all --new " +
                    "--name=\"GameFilter UDP Fast\" --filter-udp=%GameFilterUDP% --ipset=\"%LISTS%ipset-all.txt\" --import=i --out-range=-n4 --payload=all --lua-desync=fake:blob=ACTIVE_GAME:repeats=10:payload=all"
            },

            // 6. Nebula YouTube 4K Max
            new StrategyInfo
            {
                Id = "nebula-youtube-4k",
                Name = "Nebula YouTube 4K Max",
                Description = "Максимальный пробив YouTube и googlevideo.com: wssize + QUIC Upgrade v2 + двойная TLS-подмена + тройной multisplit.",
                Category = "Nebula",
                IsRecommended = false,
                UsesTcpTimestamps = true,
                SortOrder = 6,
                RawArguments =
                    CommonHeader + "--lua-init=@\"%LUA%quic-upgrade.lua\" " + Templates +
                    "--name=\"YouTube QUIC V2\" --filter-udp=443 --hostlist=\"%LISTS%list-google.txt\" --payload=quic_initial --lua-desync=fake:blob=quic_google2:repeats=6 --lua-desync=quic_upgrade --lua-desync=udplen:increment=32:min=1200:max=1350 --new " +
                    "--name=\"YouTube TLS Max\" --filter-tcp=443 --hostlist=\"%LISTS%list-google.txt\" --payload=tls_client_hello --lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=8 --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=7 --lua-desync=multisplit:pos=sld,sld+3,endhost-1:seqovl=600:seqovl_pattern=tls_google3:ip_id=zero --new " +
                    DiscordSections +
                    "--name=\"General TLS\" --filter-tcp=80,443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=6 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum"
            },

            // 7. Nebula Discord All-in-One
            new StrategyInfo
            {
                Id = "nebula-discord-aio",
                Name = "Nebula Discord All-in-One",
                Description = "Усиленный профиль под Discord: обновления, шлюз, картинки CDN, голос UDP и веб-сокеты.",
                Category = "Nebula",
                IsRecommended = false,
                UsesTcpTimestamps = true,
                SortOrder = 7,
                RawArguments =
                    CommonHeader + Templates + DiscordSections +
                    "--name=\"Discord Web & CDN\" --filter-tcp=443 --hostlist-domains=discord.com,discordapp.com,discordapp.net,discord.gg,discordcdn.com --payload=tls_client_hello --lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=8 --lua-desync=fake:blob=tls_google:tcp_ts=-600000:repeats=8 --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google --new " +
                    "--name=\"Discord QUIC\" --filter-udp=443 --hostlist-domains=discord.com,discordapp.com,discord.gg,discord.media --payload=quic_initial --lua-desync=fake:blob=quic_google2:repeats=6 --new " +
                    "--name=\"General TLS\" --filter-tcp=80,443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=6 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --new " +
                    GameFilterSections
            },

            // 8. Nebula Stealth (White SNI РФ)
            new StrategyInfo
            {
                Id = "nebula-stealth-white",
                Name = "Nebula Stealth (Белые SNI РФ)",
                Description = "Маскировка трафика под разрешённые российские сервисы (Sferum, Max.ru, 4PDA, 5ka, Lemana Pro) — для жёстких мобильных операторов.",
                Category = "Nebula",
                IsRecommended = true,
                UsesTcpTimestamps = true,
                SortOrder = 8,
                RawArguments =
                    CommonHeader + Templates + DiscordSections +
                    "--name=\"White SNI Domain QUIC\" --filter-udp=443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_lemana:repeats=5 --lua-desync=fake:blob=quic_5ka:repeats=4 --new " +
                    "--name=\"White SNI IP QUIC\" --filter-udp=443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_lemana:repeats=6 --lua-desync=fake:blob=quic_5ka:repeats=4 --new " +
                    "--name=\"White SNI Domain TLS\" --filter-tcp=80,443,8443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist=\"%LISTS%list-google.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=tls_onetrust:tcp_ts=-600000:repeats=8 --lua-desync=fake:blob=tls_5ka:tcp_ts=-600000:repeats=6 --lua-desync=multisplit:pos=1:seqovl=664:seqovl_pattern=tls_onetrust --payload=http_req --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=5 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --new " +
                    "--name=\"White SNI IP TLS\" --filter-tcp=80,443,8443 --ipset=\"%LISTS%ipset-all.txt\" --import=h --payload=tls_client_hello --lua-desync=fake:blob=tls_onetrust:tcp_ts=-600000:repeats=8 --lua-desync=fake:blob=tls_5ka:tcp_ts=-600000:repeats=6 --lua-desync=multisplit:pos=1:seqovl=664:seqovl_pattern=tls_onetrust --payload=http_req --lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=5 --lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum --new " +
                    GameFilterSections
            }
        ];
    }

    /// <summary>Извлекает аргументы winws2.exe из .bat файла Flowseal 2.0.0.</summary>
    public static StrategyInfo? ParseBatStrategyFile(string filePath)
    {
        var content = File.ReadAllText(filePath, Encoding.UTF8);
        var rawArgs = ExtractWinWs2ArgumentsFromBat(content);
        if (string.IsNullOrWhiteSpace(rawArgs))
            return null;

        var baseName = Path.GetFileNameWithoutExtension(filePath);
        var id = MakeSlug(baseName);

        if (CuratedMetadata.TryGetValue(baseName, out var meta))
        {
            return new StrategyInfo
            {
                Id = id,
                Name = meta.Name,
                Description = meta.Desc,
                Category = meta.Category,
                RawArguments = rawArgs,
                SourceFile = filePath,
                IsRecommended = meta.Recommended,
                UsesTcpTimestamps = rawArgs.Contains("tcp_ts=", StringComparison.OrdinalIgnoreCase),
                SortOrder = meta.Order
            };
        }

        var altMatch = Regex.Match(baseName, @"ALT(\d+)", RegexOptions.IgnoreCase);
        int order = altMatch.Success && int.TryParse(altMatch.Groups[1].Value, out var n) ? 80 + n : 120;
        var cleanName = baseName.StartsWith("general (", StringComparison.OrdinalIgnoreCase) && baseName.EndsWith(')')
            ? baseName["general (".Length..^1]
            : baseName;

        return new StrategyInfo
        {
            Id = id,
            Name = cleanName,
            Description = $"Альтернативная стратегия обхода ({cleanName}).",
            Category = "Альтернативные",
            RawArguments = rawArgs,
            SourceFile = filePath,
            IsRecommended = false,
            UsesTcpTimestamps = rawArgs.Contains("tcp_ts=", StringComparison.OrdinalIgnoreCase),
            SortOrder = order
        };
    }

    public static string? ExtractWinWs2ArgumentsFromBat(string batContent)
    {
        var lines = batContent.Replace("\r\n", "\n").Split('\n');
        var sb = new StringBuilder();
        bool capturing = false;

        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (!capturing)
            {
                int idx = line.IndexOf("winws2.exe\"", StringComparison.OrdinalIgnoreCase);
                int tokenLen = "winws2.exe\"".Length;
                if (idx < 0)
                {
                    idx = line.IndexOf("winws2.exe", StringComparison.OrdinalIgnoreCase);
                    tokenLen = "winws2.exe".Length;
                }

                if (idx < 0)
                    continue;

                capturing = true;
                var tail = line[(idx + tokenLen)..].Trim();
                AppendBatSegment(sb, tail, out bool continues);
                if (!continues)
                    break;
            }
            else
            {
                if (string.IsNullOrWhiteSpace(line))
                    continue;
                if (line.StartsWith("::", StringComparison.Ordinal) || line.StartsWith("rem ", StringComparison.OrdinalIgnoreCase))
                    continue;

                AppendBatSegment(sb, line, out bool continues);
                if (!continues)
                    break;
            }
        }

        var result = sb.ToString().Trim();
        return result.Length == 0 ? null : result;
    }

    private static void AppendBatSegment(StringBuilder sb, string line, out bool continues)
    {
        continues = line.EndsWith('^');
        var segment = continues ? line[..^1].TrimEnd() : line;
        if (segment.Length > 0)
        {
            if (sb.Length > 0)
                sb.Append(' ');
            sb.Append(segment);
        }
    }

    /// <summary>Компилирует стратегию в точный список аргументов с учётом гибких настроек Tuning.</summary>
    public CompiledStrategy Compile(StrategyInfo strategy, NebulaSettings settings)
    {
        var (gfTcp, gfUdp) = ResolveGameFilterPorts(settings);
        var (ytOptions, ytProfile) = ResolveYoutubeWs(settings.YoutubeWsMode);

        string binPath = EnsureTrailingSeparator(_paths.BinDir);
        string listsPath = EnsureTrailingSeparator(_paths.ListsDir);
        string luaPath = EnsureTrailingSeparator(_paths.LuaDir);

        var expanded = strategy.RawArguments
            .Replace("%BIN%", binPath, StringComparison.OrdinalIgnoreCase)
            .Replace("%LISTS%", listsPath, StringComparison.OrdinalIgnoreCase)
            .Replace("%LUA%", luaPath, StringComparison.OrdinalIgnoreCase)
            .Replace("%GameFilterTCP%", gfTcp, StringComparison.OrdinalIgnoreCase)
            .Replace("%GameFilterUDP%", gfUdp, StringComparison.OrdinalIgnoreCase)
            .Replace("%GameFilter%", gfTcp, StringComparison.OrdinalIgnoreCase)
            .Replace("%YoutubeWSOptions%", ytOptions, StringComparison.OrdinalIgnoreCase)
            .Replace("%YoutubeWSProfile%", ytProfile, StringComparison.OrdinalIgnoreCase);

        var rawArgs = TokenizeCommandLine(expanded);
        var finalArgs = new List<string>(rawArgs.Count + 4);

        if (settings.Tuning.EnableDebugLog && !rawArgs.Any(a => a.StartsWith("--debug", StringComparison.OrdinalIgnoreCase)))
            finalArgs.Add("--debug=1");

        foreach (var arg in rawArgs)
        {
            if (arg.StartsWith("--lua-desync=", StringComparison.OrdinalIgnoreCase))
            {
                var body = arg["--lua-desync=".Length..];
                finalArgs.Add("--lua-desync=" + OrchestratorBuilder.ApplyTuningToAction(body, settings.Tuning));
            }
            else
            {
                finalArgs.Add(arg);
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.Tuning.ExtraArguments))
            finalArgs.AddRange(TokenizeCommandLine(settings.Tuning.ExtraArguments));

        var preview = $"winws2.exe {string.Join(' ', finalArgs.Select(QuoteForPreview))}";

        return new CompiledStrategy(
            strategy,
            _paths.WinWs2Path,
            _paths.BinDir,
            finalArgs,
            preview);
    }

    public static bool IsValidPortRange(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var compact = raw.Replace(" ", string.Empty);
        var parts = compact.Split(',', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
            return false;

        foreach (var part in parts)
        {
            var bounds = part.Split('-');
            if (bounds.Length is < 1 or > 2)
                return false;

            if (!int.TryParse(bounds[0], out int start) || start is < 1 or > 65535)
                return false;

            if (bounds.Length == 2)
            {
                if (!int.TryParse(bounds[1], out int end) || end is < 1 or > 65535 || start > end)
                    return false;
            }
        }

        return true;
    }

    internal static (string Tcp, string Udp) ResolveGameFilterPorts(NebulaSettings settings)
    {
        var tcpRange = IsValidPortRange(settings.GameFilterTcpPorts)
            ? settings.GameFilterTcpPorts.Replace(" ", string.Empty)
            : "1024-65535";
        var udpRange = IsValidPortRange(settings.GameFilterUdpPorts)
            ? settings.GameFilterUdpPorts.Replace(" ", string.Empty)
            : "1024-65535";

        return settings.GameFilterMode switch
        {
            GameFilterMode.All => (tcpRange, udpRange),
            GameFilterMode.Tcp => (tcpRange, "12"),
            GameFilterMode.Udp => ("12", udpRange),
            _ => ("12", "12")
        };
    }

    internal static IReadOnlyList<string> BuildYoutubeWsProfileArgs(YoutubeWsMode mode)
    {
        var list = new List<string>
        {
            "--name=GooglevideoWS",
            "--filter-tcp=443",
            "--hostlist-domains=googlevideo.com",
            "--payload=all",
            "--in-range=-s1",
            "--lua-desync=wssize_first_retry",
            "--lua-desync=wssize_compensate",
            "--in-range=x",
            "--lua-desync=wssize:wsize=1:scale=1",
            "--payload=tls_client_hello"
        };

        switch (mode)
        {
            case YoutubeWsMode.WsFake:
                list.Add("--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5");
                list.Add("--lua-desync=multidisorder:pos=1,midsld:ip_id=zero");
                break;
            case YoutubeWsMode.WsDisorder2:
                list.Add("--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero");
                break;
            default:
                list.Add("--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero");
                break;
        }

        list.Add("--new");
        return list;
    }

    private (string Options, string Profile) ResolveYoutubeWs(YoutubeWsMode mode)
    {
        if (mode == YoutubeWsMode.Disabled)
            return (string.Empty, string.Empty);

        var compensate = Path.Combine(_paths.LuaDir, "wssize-compensate.lua");
        var retry = Path.Combine(_paths.LuaDir, "wssize-retry.lua");
        if (!File.Exists(compensate) || !File.Exists(retry))
            return (string.Empty, string.Empty);

        string actions;
        string extra = string.Empty;
        switch (mode)
        {
            case YoutubeWsMode.WsFake:
                actions = "--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero";
                extra = "--blob=gz:0x00000000";
                break;
            case YoutubeWsMode.WsDisorder2:
                actions = "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero";
                break;
            default:
                actions = "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero";
                break;
        }

        var options = $"--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@\"{compensate}\" --lua-init=@\"{retry}\"";
        if (!string.IsNullOrEmpty(extra))
            options += " " + extra;

        var profile = $"--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x --lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello {actions} --new";
        return (options, profile);
    }

    public static IReadOnlyList<string> TokenizeCommandLine(string commandLine)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();
        bool inQuotes = false;

        foreach (char ch in commandLine)
        {
            if (ch == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }

            if (char.IsWhiteSpace(ch) && !inQuotes)
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                }

                continue;
            }

            current.Append(ch);
        }

        if (current.Length > 0)
            tokens.Add(current.ToString());

        return tokens;
    }

    public static string MakeSlug(string text)
    {
        var sb = new StringBuilder();
        bool prevDash = false;
        foreach (char ch in text.ToLowerInvariant())
        {
            if (char.IsAsciiLetterOrDigit(ch))
            {
                sb.Append(ch);
                prevDash = false;
            }
            else if (!prevDash && sb.Length > 0)
            {
                sb.Append('-');
                prevDash = true;
            }
        }

        return sb.ToString().TrimEnd('-');
    }

    private static string EnsureTrailingSeparator(string path) =>
        path.EndsWith(Path.DirectorySeparatorChar) ? path : path + Path.DirectorySeparatorChar;

    private static string QuoteForPreview(string arg) =>
        arg.Contains(' ') ? $"\"{arg}\"" : arg;
}
