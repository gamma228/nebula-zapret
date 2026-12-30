using System.Text.Json;
using System.Text.Json.Serialization;

using Nebula.Core.GeoProxy;

namespace Nebula.Core.Models;

/// <summary>Основной режим запуска Nebula: умный оркестратор Nebula или выбранный пресет.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum LaunchMode
{
    SmartOrchestrator,
    Preset
}

/// <summary>Режим фильтрации игровых портов (1024-65535).</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum GameFilterMode
{
    Disabled,
    All,
    Tcp,
    Udp
}

/// <summary>Режим обхода замедления YouTube (googlevideo.com) через wssize + Lua.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum YoutubeWsMode
{
    Disabled,
    WsDisorder,
    WsDisorder2,
    WsFake
}

/// <summary>Режим фильтрации по IP-списку ipset-all.txt.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum IpSetMode
{
    Loaded,
    None,
    Any
}

/// <summary>Интенсивность повторов fake-пакетов.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RepeatsProfile
{
    Light,
    Normal,
    Aggressive
}

/// <summary>Режим обработки QUIC (UDP 443).</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum QuicBypassMode
{
    Standard,
    UpgradeV2,
    BlockForceTcp,
    Disabled
}

/// <summary>Визуальная тема интерфейса Nebula.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum NebulaTheme
{
    Obsidian,
    Graphite
}

/// <summary>Настройки умного адаптивного оркестратора Nebula v3.0.</summary>
public sealed class OrchestratorSettings
{
    /// <summary>Умная группировка CDN-субдоменов (googlevideo, ytimg, discord, twitch, steam и др.).</summary>
    public bool EnableSmartCdnGrouping { get; set; } = true;
    /// <summary>Сколько сбоев подряд нужно для переключения домена на следующую стратегию (fails=N).</summary>
    public int FailsThreshold { get; set; } = 2;

    /// <summary>Окно времени в секундах для счётчика сбоев (time=N).</summary>
    public int WindowSeconds { get; set; } = 60;

    /// <summary>Сколько TCP-ретрансмитов подряд считать тихим дропом DPI (retrans=N).</summary>
    public int RetransThreshold { get; set; } = 3;

    /// <summary>Посылать локальный RST при тихом дропе (по умолчанию выкл: Nebula бесшовно меняет рецепт прямо на ретрансмите без обрыва сокета).</summary>
    public bool SendResetOnSilentDrop { get; set; } = false;

    /// <summary>Включить отдельную ротацию circular для UDP/QUIC (порт 443).</summary>
    public bool EnableUdpOrchestrator { get; set; } = true;

    /// <summary>Сохранять выделенные профили Discord Voice и Discord Media поверх оркестратора.</summary>
    public bool DedicatedDiscordProfiles { get; set; } = true;

    /// <summary>Включить подробный вывод (--debug=1) для живого монитора переключений оркестратора.</summary>
    public bool VerboseOrchestratorLog { get; set; } = true;

    /// <summary>Упорядоченный список рецептов в кольце ротации circular (все 16 по умолчанию с нулевым сдвигом Seq для 100% скорости загрузок).</summary>
    public List<string> EnabledRecipes { get; set; } =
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
}

/// <summary>Гибкие переопределения параметров обхода (подделки SNI, повторы, QUIC, доп. флаги).</summary>
public sealed class BypassTuningSettings
{
    /// <summary>Переопределение TLS fake blob ("default" — как в пресете, либо имя из blobs.lua).</summary>
    public string TlsFakeBlob { get; set; } = "default";

    /// <summary>Переопределение QUIC fake blob ("default" — как в пресете, либо имя из blobs.lua).</summary>
    public string QuicFakeBlob { get; set; } = "default";

    /// <summary>Интенсивность повторов fake-пакетов.</summary>
    public RepeatsProfile RepeatsProfile { get; set; } = RepeatsProfile.Normal;

    /// <summary>Режим обработки QUIC (UDP 443).</summary>
    public QuicBypassMode QuicMode { get; set; } = QuicBypassMode.UpgradeV2;

    /// <summary>Включить подробный отладочный журнал движка Nebula.</summary>
    public bool EnableDebugLog { get; set; } = false;

    /// <summary>Дополнительные параметры переопределения (например: poison=badseq split=disorder sni=max.ru ttl=4).</summary>
    public string ExtraArguments { get; set; } = string.Empty;
}

/// <summary>Пользовательская стратегия обхода DPI.</summary>
public sealed record CustomStrategyDefinition
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public string Description { get; init; } = string.Empty;
    public required string RawArguments { get; init; }
}

/// <summary>Настройки встроенного Telegram MTProto WebSocket Proxy.</summary>
public sealed class TelegramProxySettings
{
    public const string DefaultDcRedirects = "2:149.154.167.220, 4:149.154.167.220";
    public const string MediaFixDc4Only = "4:149.154.167.220";

    /// <summary>Порт локального MTProto-прокси (по умолчанию 1443).</summary>
    public int Port { get; set; } = 1443;

    /// <summary>Разрешить подключения из локальной сети (0.0.0.0 — удобно для Telegram на телефоне по Wi-Fi).</summary>
    public bool AllowLanAccess { get; set; } = false;

    /// <summary>16-байтный hex-секрет MTProto-прокси (генерируется автоматически один раз).</summary>
    public string Secret { get; set; } = string.Empty;

    /// <summary>Автоматически запускать Telegram WS Proxy при открытии Nebula.</summary>
    public bool AutoStartWithApp { get; set; } = false;

    /// <summary>Размер пула прогретых WebSocket-соединений на каждый DC (0 — отключить пул).</summary>
    public int PoolSize { get; set; } = 4;

    /// <summary>Таблица перенаправления DC -> IP для прямого Telegram WS (например, 2:149.154.167.220, 4:149.154.167.220).</summary>
    public string DcRedirects { get; set; } = DefaultDcRedirects;

    /// <summary>SNI-домен для Domain Fronting при прямом WS-подключении.</summary>
    public string FrontingSni { get; set; } = "sprinthost.ru";

    /// <summary>Включить резервный обход через CF Proxy, если прямой Telegram WS недоступен.</summary>
    public bool EnableCfProxyFallback { get; set; } = true;

    /// <summary>Ускорять загрузку медиа, голосовых, видео и файлов через HTTP/2 (Cloudflare /api, все DC1–DC5).</summary>
    public bool EnableCfH2Media { get; set; } = true;

    /// <summary>Использовать HTTP (порт 80) вместо TLS 443 для CF Proxy / Worker.</summary>
    public bool DisableCfTls { get; set; } = false;

    /// <summary>Свои домены CF Proxy (через запятую или с новой строки; если пусто — используется авто-пул).</summary>
    public string CfProxyCustomDomains { get; set; } = string.Empty;

    /// <summary>Свои домены Cloudflare Worker (через запятую или с новой строки).</summary>
    public string CfWorkerDomains { get; set; } = string.Empty;

    /// <summary>Принудительно использовать тестовые дата-центры Telegram.</summary>
    public bool ForceTestDc { get; set; } = false;

    public void EnsureValidDefaults()
    {
        if (Port < 1 || Port > 65535)
            Port = 1443;
        if (PoolSize < 0 || PoolSize > 16)
            PoolSize = 4;
        if (string.IsNullOrWhiteSpace(FrontingSni))
            FrontingSni = "sprinthost.ru";
        if (string.IsNullOrWhiteSpace(Secret) || !Nebula.Core.Telegram.MtProtoProtocol.TryParseSecret(Secret, out _))
            Secret = Nebula.Core.Telegram.MtProtoProtocol.GenerateRandomSecretHex();
    }

    public TelegramProxySettings Clone() => new()
    {
        Port = Port,
        AllowLanAccess = AllowLanAccess,
        Secret = Secret,
        AutoStartWithApp = AutoStartWithApp,
        PoolSize = PoolSize,
        DcRedirects = DcRedirects,
        FrontingSni = FrontingSni,
        EnableCfProxyFallback = EnableCfProxyFallback,
        EnableCfH2Media = EnableCfH2Media,
        DisableCfTls = DisableCfTls,
        CfProxyCustomDomains = CfProxyCustomDomains,
        CfWorkerDomains = CfWorkerDomains,
        ForceTestDc = ForceTestDc
    };
}

/// <summary>Сохраняемые настройки приложения Nebula.</summary>
public sealed class NebulaSettings
{
    public const int CurrentSchemaVersion = 7;
    public int ConfigSchemaVersion { get; set; } = CurrentSchemaVersion;
    public LaunchMode LaunchMode { get; set; } = LaunchMode.SmartOrchestrator;
    public string ActiveScenarioId { get; set; } = "universal";
    public string SelectedStrategyId { get; set; } = "nebula-universal-v14";
    public bool EnableSentinelAutoHeal { get; set; } = true;
    public GameFilterMode GameFilterMode { get; set; } = GameFilterMode.All;
    public string GameFilterTcpPorts { get; set; } = "1024-65535";
    public string GameFilterUdpPorts { get; set; } = "1024-65535";
    public YoutubeWsMode YoutubeWsMode { get; set; } = YoutubeWsMode.WsDisorder;
    public IpSetMode IpSetMode { get; set; } = IpSetMode.Loaded;
    public List<string> EnabledServicePacks { get; set; } = ["youtube", "discord", "cloudflare", "games", "social"];
    public bool AutoStartBypassOnLaunch { get; set; } = false;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool StartMinimized { get; set; } = false;
    public bool AutoEnableTcpTimestamps { get; set; } = true;
    public bool AutoFixRobloxCdn { get; set; } = true;
    public NebulaTheme Theme { get; set; } = NebulaTheme.Obsidian;
    public OrchestratorSettings Orchestrator { get; set; } = new();
    public BypassTuningSettings Tuning { get; set; } = new();
    public TelegramProxySettings TelegramProxy { get; set; } = new();
    public GeoProxySettings GeoProxy { get; set; } = new();
    public List<CustomStrategyDefinition> CustomStrategies { get; set; } = [];
}

/// <summary>Централизованные пути приложения и драйвера WinDivert.</summary>
public sealed class NebulaPaths
{
    public string AppRoot { get; }
    public string EngineRoot { get; }
    public string BinDir => Path.Combine(EngineRoot, "bin");
    public string ListsDir => Path.Combine(EngineRoot, "lists");
    public string TargetsFile => Path.Combine(EngineRoot, "targets.txt");
    public string ConfigDir => Path.Combine(AppRoot, "config");
    public string LogsDir => Path.Combine(AppRoot, "logs");
    public string SettingsPath => Path.Combine(ConfigDir, "nebula.json");
    public string WinDivertDllPath => Path.Combine(BinDir, "WinDivert.dll");
    public string WinDivertSysPath => Path.Combine(BinDir, "WinDivert64.sys");

    public NebulaPaths(string appRoot, string? engineRoot = null)
    {
        AppRoot = Path.GetFullPath(appRoot);
        EngineRoot = Path.GetFullPath(engineRoot ?? ResolveEngineRoot(AppRoot));
    }

    public static NebulaPaths Detect()
    {
        var baseDir = AppContext.BaseDirectory;
        return new NebulaPaths(baseDir, ResolveEngineRoot(baseDir));
    }

    private static string ResolveEngineRoot(string startDir)
    {
        var direct = Path.Combine(startDir, "engine");
        if (Directory.Exists(direct))
            return direct;

        var current = new DirectoryInfo(startDir);
        for (int i = 0; i < 6 && current.Parent is not null; i++)
        {
            current = current.Parent;
            var candidate = Path.Combine(current.FullName, "engine");
            if (Directory.Exists(candidate))
                return candidate;
        }

        return direct;
    }

    public void EnsureDirectories()
    {
        Directory.CreateDirectory(ConfigDir);
        Directory.CreateDirectory(LogsDir);
    }
}

/// <summary>Атомарное чтение и запись настроек Nebula в JSON.</summary>
public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private readonly string _settingsPath;

    public SettingsStore(string settingsPath)
    {
        _settingsPath = settingsPath;
    }

    public NebulaSettings Load()
    {
        try
        {
            if (!File.Exists(_settingsPath))
            {
                var fresh = new NebulaSettings();
                fresh.TelegramProxy.EnsureValidDefaults();
                fresh.GeoProxy.EnsureValidDefaults();
                return fresh;
            }

            var json = File.ReadAllText(_settingsPath);
            var loaded = JsonSerializer.Deserialize<NebulaSettings>(json, JsonOptions);
            if (loaded is null)
            {
                var fresh = new NebulaSettings();
                fresh.TelegramProxy.EnsureValidDefaults();
                fresh.GeoProxy.EnsureValidDefaults();
                return fresh;
            }

            loaded.Orchestrator ??= new OrchestratorSettings();
            loaded.Tuning ??= new BypassTuningSettings();
            loaded.TelegramProxy ??= new TelegramProxySettings();
            loaded.TelegramProxy.EnsureValidDefaults();
            loaded.GeoProxy ??= new GeoProxySettings();
            loaded.GeoProxy.EnsureValidDefaults();
            loaded.CustomStrategies ??= [];
            loaded.EnabledServicePacks ??= ["youtube", "discord", "cloudflare", "games", "social"];

            // Одноразовая миграция старых конфигов v3.0-v3.4 -> v3.5 (zero-overhead kernel filter + 16 универсальных рецептов)
            if (loaded.ConfigSchemaVersion < NebulaSettings.CurrentSchemaVersion)
            {
                if (loaded.ConfigSchemaVersion < 4)
                {
                    loaded.Orchestrator.SendResetOnSilentDrop = false;
                    if (loaded.Orchestrator.RetransThreshold < 3)
                        loaded.Orchestrator.RetransThreshold = 3;
                    loaded.Orchestrator.EnabledRecipes.RemoveAll(r =>
                        r.Equals("tlsrec3-md5-disorder", StringComparison.OrdinalIgnoreCase));
                }

                // Добавляем новые универсальные zero-overhead рецепты v3.5 в кольцо без потери пользовательских
                foreach (var rec in new[]
                {
                    "md5sig-sferum",
                    "universal-hybrid-ts-md5",
                    "universal-badack-disorder",
                    "universal-fakedisorder-autottl",
                    "hybrid-ttl-md5-micro",
                    "universal-hostfake-disorder",
                    "universal-badack-autottl",
                    "universal-md5-multisplit",
                    "multisni-autottl-split",
                    "universal-pure-microdisorder"
                })
                {
                    if (!loaded.Orchestrator.EnabledRecipes.Contains(rec, StringComparer.OrdinalIgnoreCase))
                        loaded.Orchestrator.EnabledRecipes.Add(rec);
                }

                // Миграция v3.6 -> v3.7: добавляем пакеты нейросетей в AI / Гео-обход по умолчанию
                if (loaded.ConfigSchemaVersion < 6)
                {
                    loaded.GeoProxy.EnableDesktopAppSniRouter = true;
                    foreach (var packId in GeoServicePacks.AllAiPackIds)
                    {
                        if (!loaded.GeoProxy.EnabledGeoPacks.Contains(packId, StringComparer.OrdinalIgnoreCase))
                            loaded.GeoProxy.EnabledGeoPacks.Add(packId);
                    }
                }

                // Миграция v3.8.3: отключаем агрессивный SendResetOnSilentDrop со старых профилей (чтобы запретка не слала RST в TG Proxy / браузер)
                if (loaded.ConfigSchemaVersion < 7)
                {
                    loaded.Orchestrator.SendResetOnSilentDrop = false;
                }

                loaded.ConfigSchemaVersion = NebulaSettings.CurrentSchemaVersion;
            }

            return loaded;
        }
        catch
        {
            return new NebulaSettings();
        }
    }

    public void Save(NebulaSettings settings)
    {
        var dir = Path.GetDirectoryName(_settingsPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var temp = _settingsPath + ".tmp";
        var json = JsonSerializer.Serialize(settings, JsonOptions);
        File.WriteAllText(temp, json);
        File.Move(temp, _settingsPath, overwrite: true);
    }

    public string Serialize(NebulaSettings settings) => JsonSerializer.Serialize(settings, JsonOptions);

    public NebulaSettings? Deserialize(string json) => JsonSerializer.Deserialize<NebulaSettings>(json, JsonOptions);
}
