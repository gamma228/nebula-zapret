using System.Text.RegularExpressions;
using Nebula.Core.Models;

namespace Nebula.Core.Engine;

/// <summary>Один рецепт (шаг) внутри адаптивного кольца умного оркестратора Nebula.</summary>
public sealed record OrchestratorRecipe(
    string Id,
    string Name,
    string Tag,
    string Description,
    bool RequiresTcpTimestamps,
    IReadOnlyList<string> TlsActions,
    IReadOnlyList<string> HttpActions);

/// <summary>Живое событие, распарсенное из телеметрии умного оркестратора Nebula.</summary>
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
/// Собирает самообучающийся профиль умного адаптивного оркестратора Nebula (nebula-core.lua):
/// умная группировка CDN-семейств, адаптивный рейтинг рецептов при сбоях DPI и живая телеметрия по доменам.
/// </summary>
public sealed class OrchestratorBuilder
{
    public static IReadOnlyList<OrchestratorRecipe> BuiltInRecipes { get; } =
    [
        new(
            "alt11-sferum",
            "ALT11 Sferum + Multisplit",
            "Универсальный",
            "Подделка STUN2 + TLS Sferum + разбиение seqovl=661. Лучший базовый рецепт для РФ.",
            RequiresTcpTimestamps: true,
            TlsActions:
            [
                "fake:blob=stun2:tcp_ts=-600000:repeats=6",
                "fake:blob=tls_sferum:tcp_ts=-600000:repeats=6",
                "multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum"
            ],
            HttpActions:
            [
                "fake:blob=tls_sferum:tcp_ts=-600000:repeats=5",
                "multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum"
            ]),

        new(
            "google-disorder",
            "Fake Google + Multidisorder",
            "YouTube / TLS",
            "Подделка Google TLS + обратный порядок сегментов multidisorder (pos=1,midsld).",
            RequiresTcpTimestamps: true,
            TlsActions:
            [
                "fake:blob=tls_google:tcp_ts=-600000:repeats=6",
                "multidisorder:pos=1,midsld:ip_id=zero"
            ],
            HttpActions:
            [
                "multidisorder:pos=method+2,midsld"
            ]),

        new(
            "hostfakesplit",
            "HostFakeSplit (Google SNI)",
            "Анти-DPI",
            "Вставка поддельного имени www.google.com прямо в разрыв ClientHello.",
            RequiresTcpTimestamps: true,
            TlsActions:
            [
                "hostfakesplit:host=www.google.com:tcp_ts=-600000:ip_id=zero"
            ],
            HttpActions:
            [
                "hostfakesplit:host=www.google.com:tcp_ts=-600000"
            ]),

        new(
            "youtube-zero4",
            "Zero4 + Fake TLS + Multisplit",
            "Жёсткий ТСПУ",
            "Агрессивный рецепт с badseq/badack + rnd/dupsid TLS + тройной multisplit.",
            RequiresTcpTimestamps: false,
            TlsActions:
            [
                "fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=6",
                "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5",
                "multisplit:pos=sld,sld+3,endhost-1:seqovl=600:seqovl_pattern=tls_google3:ip_id=zero"
            ],
            HttpActions:
            [
                "fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:repeats=4",
                "multisplit:pos=method+2,midsld"
            ]),

        new(
            "badseq-no-ts",
            "Без Timestamps (BadSeq + 4PDA)",
            "Без tcp_ts",
            "Работает даже на провайдерах и роутерах, режущих TCP Timestamps.",
            RequiresTcpTimestamps: false,
            TlsActions:
            [
                "fake:blob=tls_4pda:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=6",
                "multidisorder:pos=1,midsld:ip_id=zero"
            ],
            HttpActions:
            [
                "fake:blob=tls_4pda:tcp_seq=-10000:tcp_ack=-66000:repeats=4",
                "multidisorder:pos=method+2"
            ]),

        new(
            "white-sni-max",
            "Белый SNI (Max.ru / Sferum)",
            "Мобильные сети",
            "Маскировка под разрешённые российские SNI с наложением seqovl.",
            RequiresTcpTimestamps: true,
            TlsActions:
            [
                "fake:blob=tls_onetrust:tcp_ts=-600000:repeats=8",
                "multisplit:pos=1:seqovl=664:seqovl_pattern=tls_onetrust"
            ],
            HttpActions:
            [
                "fake:blob=tls_onetrust:tcp_ts=-600000:repeats=6",
                "multisplit:pos=1"
            ]),

        new(
            "fake-tls-rnd",
            "Random TLS Mod + MidSLD Split",
            "Облака / CF",
            "Случайный SessionID + подмена SNI + чистое деление по середине домена.",
            RequiresTcpTimestamps: true,
            TlsActions:
            [
                "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ts=-600000:repeats=6",
                "multisplit:pos=1,midsld:ip_id=zero"
            ],
            HttpActions:
            [
                "multisplit:pos=method+2"
            ]),

        new(
            "fakedsplit-aggressive",
            "FakedSplit + Multidisorder",
            "Резервный",
            "Комбинированный fakedsplit для нестандартных фильтров DPI.",
            RequiresTcpTimestamps: true,
            TlsActions:
            [
                "fakedsplit:pos=1,midsld:tcp_ts=-600000:ip_id=zero"
            ],
            HttpActions:
            [
                "fakedsplit:pos=method+2:tcp_ts=-600000"
            ])
    ];

    private static readonly Regex RotateRegex = new(@"circular:\s*rotate strategy to\s*(\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex CurrentRegex = new(@"circular:\s*current strategy\s*(\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex NebulaRotateRegex = new(@"\[NEBULA-ORCH\]\s*ROTATE\s+host=([^\s]+)\s+from=(\d+)\s+to=(\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex NebulaLockRegex = new(@"\[NEBULA-ORCH\]\s*LOCK\s+host=([^\s]+)\s+strategy=(\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex NebulaInitRegex = new(@"\[NEBULA-ORCH\]\s*INIT\s+host=([^\s]+)\s+strategy=(\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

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

    /// <summary>
    /// Генерирует живой CompiledStrategy для winws2.exe в режиме умного адаптивного оркестратора Nebula.
    /// </summary>
    public CompiledStrategy Build(NebulaSettings settings)
    {
        var orch = settings.Orchestrator;
        var recipes = ResolveOrderedRecipes(orch);
        var (gfTcp, gfUdp) = StrategyCatalog.ResolveGameFilterPorts(settings);

        int fails = Math.Clamp(orch.FailsThreshold, 1, 10);
        int window = Math.Clamp(orch.WindowSeconds, 15, 300);
        int retrans = Math.Clamp(orch.RetransThreshold, 1, 6);

        var args = new List<string>();

        if (orch.VerboseOrchestratorLog || settings.Tuning.EnableDebugLog)
            args.Add("--debug=1");

        // WinDivert фильтры: входящий трафик 80,443 обязателен для детектора RST и HTTP-редиректов circular!
        var tcpOutPorts = $"80,443,2053,2083,2087,2096,8443,{gfTcp}";
        var udpOutPorts = $"443,19294-19344,50000-50100,{gfUdp}";

        args.Add($"--wf-tcp-out={tcpOutPorts}");
        args.Add("--wf-tcp-in=80,443");
        args.Add($"--wf-udp-out={udpOutPorts}");
        if (orch.EnableUdpOrchestrator && settings.Tuning.QuicMode != QuicBypassMode.Disabled)
            args.Add("--wf-udp-in=443");

        args.Add("--ctrack-disable=0");
        args.Add("--ipcache-hostname=1");
        args.Add("--ipcache-lifetime=8400");

        if (settings.YoutubeWsMode != YoutubeWsMode.Disabled)
            args.Add("--wf-tcp-empty=1");

        args.Add("--blob=zero4:0x00000000");

        // Подключаем Lua-модули в правильном порядке
        AddLuaInit(args, "blobs.lua");
        AddLuaInit(args, "zapret-lib.lua");
        AddLuaInit(args, "zapret-antidpi.lua");
        AddLuaInit(args, "zapret-auto.lua");
        AddLuaInitIfExists(args, "nebula-core.lua");
        if (settings.Tuning.QuicMode == QuicBypassMode.UpgradeV2)
            AddLuaInitIfExists(args, "quic-upgrade.lua");

        if (settings.YoutubeWsMode != YoutubeWsMode.Disabled)
        {
            AddLuaInitIfExists(args, "wssize-compensate.lua");
            AddLuaInitIfExists(args, "wssize-retry.lua");
            if (settings.YoutubeWsMode == YoutubeWsMode.WsFake)
                args.Add("--blob=gz:0x00000000");
        }

        string listsDir = _paths.ListsDir;
        string listGeneral = Path.Combine(listsDir, "list-general.txt");
        string listGeneralUser = Path.Combine(listsDir, "list-general-user.txt");
        string listGoogle = Path.Combine(listsDir, "list-google.txt");
        string listExclude = Path.Combine(listsDir, "list-exclude.txt");
        string listExcludeUser = Path.Combine(listsDir, "list-exclude-user.txt");
        string ipsetAll = Path.Combine(listsDir, "ipset-all.txt");
        string ipsetExclude = Path.Combine(listsDir, "ipset-exclude.txt");
        string ipsetExcludeUser = Path.Combine(listsDir, "ipset-exclude-user.txt");

        // Шаблоны исключений
        args.Add("--template=i");
        args.Add($"--ipset-exclude={ipsetExclude}");
        args.Add($"--ipset-exclude={ipsetExcludeUser}");
        args.Add("--new");

        args.Add("--template=h");
        args.Add($"--hostlist-exclude={listExclude}");
        args.Add($"--hostlist-exclude={listExcludeUser}");
        args.Add("--import=i");
        args.Add("--new");

        // 1. Выделенный профиль YouTube WS (если включён)
        if (settings.YoutubeWsMode != YoutubeWsMode.Disabled
            && File.Exists(Path.Combine(_paths.LuaDir, "wssize-compensate.lua")))
        {
            args.AddRange(StrategyCatalog.BuildYoutubeWsProfileArgs(settings.YoutubeWsMode));
        }

        // 2. Выделенные профили Discord Voice & Media
        if (orch.DedicatedDiscordProfiles)
        {
            args.Add("--name=Discord Voice");
            args.Add("--filter-udp=19294-19344,50000-50100");
            args.Add("--filter-l7=discord,stun");
            args.Add("--payload=discord_ip_discovery,stun");
            args.Add("--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6");
            args.Add("--new");

            args.Add("--name=Discord Media");
            args.Add("--filter-tcp=2053,2083,2087,2096,8443");
            args.Add("--hostlist-domains=discord.media");
            args.Add("--payload=tls_client_hello");
            args.Add("--lua-desync=fake:blob=tls_google:tcp_ts=-600000:repeats=8");
            args.Add("--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google");
            args.Add("--new");
        }

        // 3. ГЛАВНЫЙ УМНЫЙ АДАПТИВНЫЙ ОРКЕСТРАТОР TCP:
        // ВАЖНО: в winws2 --hostlist и --ipset в одном профиле работают как логическое И!
        // Поэтому Domain TCP (по спискам доменов) и IP TCP (по ipset-all.txt) обязаны быть РАЗДЕЛЬНЫМИ профилями (--new).
        bool hasNebulaLua = File.Exists(Path.Combine(_paths.LuaDir, "nebula-core.lua"));
        string orchFunc = hasNebulaLua ? "nebula_orchestrator" : "circular";
        string hostKeyPart = hasNebulaLua && orch.EnableSmartCdnGrouping ? ":hostkey=nebula_hostkey" : string.Empty;

        void AppendTcpOrchestratorProfile(string profileName, string keyName, bool useHostlists)
        {
            string orchTcpArg = $"{orchFunc}:fails={fails}:time={window}:retrans={retrans}:inseq=4096:maxseq=32768"
                + (orch.SendResetOnSilentDrop ? ":reset" : string.Empty)
                + hostKeyPart
                + $":key={keyName}";

            args.Add($"--name={profileName}");
            args.Add("--filter-tcp=80,443,8443");
            if (useHostlists)
            {
                args.Add($"--hostlist={listGeneral}");
                args.Add($"--hostlist={listGeneralUser}");
                args.Add($"--hostlist={listGoogle}");
            }
            else
            {
                args.Add($"--ipset={ipsetAll}");
            }

            args.Add("--import=h");
            args.Add("--in-range=-s34228");
            args.Add($"--lua-desync={orchTcpArg}");

            for (int i = 0; i < recipes.Count; i++)
            {
                int num = i + 1;
                var recipe = recipes[i];

                args.Add("--payload=tls_client_hello");
                foreach (var action in recipe.TlsActions)
                    args.Add($"--lua-desync={ApplyTuningToAction(action, settings.Tuning)}:strategy={num}");

                args.Add("--payload=http_req");
                foreach (var action in recipe.HttpActions)
                    args.Add($"--lua-desync={ApplyTuningToAction(action, settings.Tuning)}:strategy={num}");
            }

            args.Add("--new");
        }

        AppendTcpOrchestratorProfile("Nebula Smart Domain TCP", "nebula_tcp", useHostlists: true);
        AppendTcpOrchestratorProfile("Nebula Smart IP TCP", "nebula_ip_tcp", useHostlists: false);

        // 4. УМНЫЙ ОРКЕСТРАТОР UDP / QUIC (порт 443) — также раздельно Domain QUIC и IP QUIC!
        if (settings.Tuning.QuicMode != QuicBypassMode.Disabled)
        {
            var quicBlob = settings.Tuning.QuicFakeBlob == "default" ? "quic_google2" : settings.Tuning.QuicFakeBlob;

            void AppendQuicOrchestratorProfile(string profileName, string keyName, bool useHostlists)
            {
                args.Add($"--name={profileName}");
                args.Add("--filter-udp=443");
                if (useHostlists)
                {
                    args.Add($"--hostlist={listGeneral}");
                    args.Add($"--hostlist={listGeneralUser}");
                    args.Add($"--hostlist={listGoogle}");
                }
                else
                {
                    args.Add($"--ipset={ipsetAll}");
                }

                args.Add("--import=h");
                args.Add("--payload=quic_initial");

                if (orch.EnableUdpOrchestrator)
                {
                    args.Add($"--lua-desync={orchFunc}:fails={fails}:time={window}:udp_out=4:udp_in=1{hostKeyPart}:key={keyName}");

                    // Стратегия 1: QUIC Fake + udplen
                    args.Add($"--lua-desync=fake:blob={quicBlob}:repeats={ScaleRepeats(4, settings.Tuning.RepeatsProfile)}:strategy=1");
                    args.Add("--lua-desync=udplen:increment=32:min=1200:max=1300:strategy=1");

                    // Стратегия 2: QUIC Upgrade v2 + Fake Google3
                    if (settings.Tuning.QuicMode == QuicBypassMode.UpgradeV2
                        && File.Exists(Path.Combine(_paths.LuaDir, "quic-upgrade.lua")))
                    {
                        args.Add("--lua-desync=quic_upgrade:strategy=2");
                        args.Add($"--lua-desync=fake:blob=quic_google3:repeats={ScaleRepeats(6, settings.Tuning.RepeatsProfile)}:strategy=2");
                    }
                    else
                    {
                        args.Add($"--lua-desync=fake:blob=quic_google:repeats={ScaleRepeats(8, settings.Tuning.RepeatsProfile)}:strategy=2");
                    }

                    // Стратегия 3: Белый QUIC (4pda / lemana)
                    args.Add($"--lua-desync=fake:blob=quic_4pda:repeats={ScaleRepeats(6, settings.Tuning.RepeatsProfile)}:strategy=3");
                    args.Add($"--lua-desync=fake:blob=quic_lemana:repeats={ScaleRepeats(4, settings.Tuning.RepeatsProfile)}:strategy=3");
                }
                else
                {
                    args.Add($"--lua-desync=fake:blob={quicBlob}:repeats={ScaleRepeats(6, settings.Tuning.RepeatsProfile)}");
                }

                args.Add("--new");
            }

            AppendQuicOrchestratorProfile("Nebula Smart Domain QUIC", "nebula_udp", useHostlists: true);
            AppendQuicOrchestratorProfile("Nebula Smart IP QUIC", "nebula_ip_udp", useHostlists: false);
        }

        // 5. Игровой фильтр (TCP + UDP — включая текстуры, ассеты и звук на портах 1024–65535)
        if (settings.GameFilterMode != GameFilterMode.Disabled)
        {
            if (settings.GameFilterMode is GameFilterMode.All or GameFilterMode.Tcp)
            {
                args.Add("--name=GameFilter TCP");
                args.Add($"--filter-tcp={gfTcp}");
                args.Add($"--ipset={ipsetAll}");
                args.Add("--import=i");
                args.Add("--out-range=-n4");
                args.Add("--payload=tls_client_hello");
                args.Add("--lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=8");
                args.Add("--lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=8");
                args.Add("--lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum");
                args.Add("--payload=http_req");
                args.Add("--lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=8");
                args.Add("--lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum");
                args.Add("--payload=unknown");
                args.Add("--lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=8:payload=all");
                args.Add("--lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=8:payload=all");
                args.Add("--lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum:payload=all");
                args.Add("--new");
            }

            if (settings.GameFilterMode is GameFilterMode.All or GameFilterMode.Udp)
            {
                args.Add("--name=GameFilter UDP");
                args.Add($"--filter-udp={gfUdp}");
                args.Add($"--ipset={ipsetAll}");
                args.Add("--import=i");
                args.Add("--out-range=-n4");
                args.Add("--payload=all");
                args.Add("--lua-desync=fake:blob=ACTIVE_GAME:repeats=10:payload=all");
            }
        }

        // Убираем висячий --new в конце, если он последний
        if (args.Count > 0 && args[^1] == "--new")
            args.RemoveAt(args.Count - 1);

        // Дополнительные пользовательские флаги
        if (!string.IsNullOrWhiteSpace(settings.Tuning.ExtraArguments))
            args.AddRange(StrategyCatalog.TokenizeCommandLine(settings.Tuning.ExtraArguments));

        var info = new StrategyInfo
        {
            Id = "nebula-smart-orchestrator",
            Name = $"Умный оркестратор Nebula ({recipes.Count} рецептов)",
            Description = $"Автоматическая ротация по доменам и CDN-семействам (fails={fails}, time={window}с, retrans={retrans}).",
            Category = "Умные",
            RawArguments = string.Join(' ', args),
            IsRecommended = true,
            IsSmartOrchestrator = true,
            UsesTcpTimestamps = recipes.Any(r => r.RequiresTcpTimestamps),
            SortOrder = 0
        };

        var preview = $"winws2.exe {string.Join(' ', args.Select(a => a.Contains(' ') ? $"\"{a}\"" : a))}";
        return new CompiledStrategy(info, _paths.WinWs2Path, _paths.BinDir, args, preview);
    }

    /// <summary>Распознаёт структурированные события [NEBULA-ORCH] и базовые события оркестратора.</summary>
    public static OrchestratorEvent? TryParseLogLine(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
            return null;

        var nRot = NebulaRotateRegex.Match(message);
        if (nRot.Success && int.TryParse(nRot.Groups[3].Value, out int toNum))
        {
            var host = nRot.Groups[1].Value;
            return new OrchestratorEvent(DateTimeOffset.Now, "rotate", $"{host} → переключён на рецепт #{toNum}", host, toNum);
        }

        var nLock = NebulaLockRegex.Match(message);
        if (nLock.Success && int.TryParse(nLock.Groups[2].Value, out int lockNum))
        {
            var host = nLock.Groups[1].Value;
            return new OrchestratorEvent(DateTimeOffset.Now, "success", $"{host} → закреплён рецепт #{lockNum}", host, lockNum);
        }

        var nInit = NebulaInitRegex.Match(message);
        if (nInit.Success && int.TryParse(nInit.Groups[2].Value, out int initNum))
        {
            var host = nInit.Groups[1].Value;
            return new OrchestratorEvent(DateTimeOffset.Now, "init", $"{host} → старт с рецепта #{initNum}", host, initNum);
        }

        var mRot = RotateRegex.Match(message);
        if (mRot.Success && int.TryParse(mRot.Groups[1].Value, out int nextNum))
            return new OrchestratorEvent(DateTimeOffset.Now, "rotate", $"Домен переключён на рецепт #{nextNum}", null, nextNum);

        if (message.Contains("automate: success detected", StringComparison.OrdinalIgnoreCase))
            return new OrchestratorEvent(DateTimeOffset.Now, "success", "Успех зафиксирован — рецепт закреплён за доменом");

        if (message.Contains("automate: failure detected", StringComparison.OrdinalIgnoreCase))
            return new OrchestratorEvent(DateTimeOffset.Now, "failure", "Обнаружен сбой DPI (RST / ретрансмит / редирект)");

        if (message.Contains("sending RST to retransmitter", StringComparison.OrdinalIgnoreCase))
            return new OrchestratorEvent(DateTimeOffset.Now, "reset", "Отправлен быстрый RST для мгновенного переключения рецепта");

        var mCur = CurrentRegex.Match(message);
        if (mCur.Success && int.TryParse(mCur.Groups[1].Value, out int curNum))
            return new OrchestratorEvent(DateTimeOffset.Now, "active", $"Применён рецепт #{curNum}", null, curNum);

        return null;
    }

    internal static string ApplyTuningToAction(string action, BypassTuningSettings tuning)
    {
        var updated = action;

        if (!string.Equals(tuning.TlsFakeBlob, "default", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(tuning.TlsFakeBlob))
        {
            updated = Regex.Replace(updated, @"blob=tls_[a-z0-9_]+", $"blob={tuning.TlsFakeBlob}", RegexOptions.IgnoreCase);
            updated = Regex.Replace(updated, @"seqovl_pattern=tls_[a-z0-9_]+", $"seqovl_pattern={tuning.TlsFakeBlob}", RegexOptions.IgnoreCase);
        }

        if (!string.Equals(tuning.QuicFakeBlob, "default", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(tuning.QuicFakeBlob))
        {
            updated = Regex.Replace(updated, @"blob=quic_[a-z0-9_]+", $"blob={tuning.QuicFakeBlob}", RegexOptions.IgnoreCase);
        }

        if (tuning.RepeatsProfile != RepeatsProfile.Normal)
        {
            updated = Regex.Replace(updated, @"repeats=(\d+)", m =>
            {
                int baseVal = int.TryParse(m.Groups[1].Value, out int n) ? n : 6;
                return $"repeats={ScaleRepeats(baseVal, tuning.RepeatsProfile)}";
            });
        }

        return updated;
    }

    internal static int ScaleRepeats(int baseCount, RepeatsProfile profile) => profile switch
    {
        RepeatsProfile.Light => Math.Max(1, (int)Math.Round(baseCount * 0.6)),
        RepeatsProfile.Aggressive => Math.Min(20, (int)Math.Round(baseCount * 1.5)),
        _ => baseCount
    };

    private void AddLuaInit(List<string> args, string fileName) =>
        args.Add($"--lua-init=@{Path.Combine(_paths.LuaDir, fileName)}");

    private void AddLuaInitIfExists(List<string> args, string fileName)
    {
        var full = Path.Combine(_paths.LuaDir, fileName);
        if (File.Exists(full))
            args.Add($"--lua-init=@{full}");
    }
}
