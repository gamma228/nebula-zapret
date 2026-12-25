using System.Diagnostics;
using System.IO;
using Nebula.Core.Diagnostics;
using Nebula.Core.Engine;
using Nebula.Core.GeoProxy;
using Nebula.Core.Models;
using Nebula.Core.SystemTools;
using Nebula.Core.Telegram;

namespace Nebula.App;

/// <summary>Единый контроллер состояния Nebula, разделяемый между вкладками и треем.</summary>
public sealed class AppStateController : IDisposable
{
    public NebulaPaths Paths { get; }
    public SettingsStore Store { get; }
    public NebulaSettings Settings { get; }
    public StrategyCatalog Catalog { get; }
    public OrchestratorBuilder Orchestrator { get; }
    public ZapretEngineService Engine { get; }
    public TgWsProxyService TgProxy { get; }
    public GeoProxyService GeoProxy { get; }
    public NebulaSentinelService Sentinel { get; }
    public DomainListsManager Lists { get; }
    public DomainSnifferService Sniffer { get; }
    public NetworkProbeService Probe { get; }
    public EnvironmentAuditor Auditor { get; }
    public UpdateService Updater { get; }

    /// <summary>Скачанное и проверенное обновление, отложенное до закрытия приложения.</summary>
    public StagedUpdate? PendingUpdateOnExit { get; set; }

    public IReadOnlyList<StrategyInfo> Strategies { get; private set; }

    public event Action? StrategiesChanged;
    public event Action? SettingsChanged;
    public event Action<string, bool>? ToastRequested;

    private int _robloxAutoFixStarted;

    public AppStateController(NebulaPaths paths, SettingsStore store, NebulaSettings settings)
    {
        Paths = paths;
        Store = store;
        Settings = settings;
        Settings.TelegramProxy.EnsureValidDefaults();
        Settings.GeoProxy.EnsureValidDefaults();
        Catalog = new StrategyCatalog(paths);
        Orchestrator = new OrchestratorBuilder(paths);
        Engine = new ZapretEngineService(paths, Catalog);
        TgProxy = new TgWsProxyService((lvl, src, msg) => Engine.Log(lvl, src, msg));
        GeoProxy = new GeoProxyService((lvl, src, msg) => Engine.Log(lvl, src, msg));
        Sentinel = new NebulaSentinelService(
            Engine,
            () => Settings.EnableSentinelAutoHeal,
            () => StartActiveModeAsync(),
            () => TgProxy.RefreshAfterNetworkChangeAsync());
        Sentinel.RecoveryTriggered += msg => NotifyToast(msg);
        Lists = new DomainListsManager(paths);
        Sniffer = new DomainSnifferService(paths);
        Engine.SniObserved += host => Sniffer.IngestHost(host);
        Probe = new NetworkProbeService();
        Auditor = new EnvironmentAuditor(paths);
        Updater = new UpdateService();

        Strategies = Catalog.LoadAll(Settings.CustomStrategies);
        Settings.IpSetMode = Lists.DetectIpSetMode();
        EnsureServicePacksInitialized();

        // Если после аварийного выключения ПК в hosts остался старый блок AI Unlocker — аккуратно чистим его на старте
        if (SystemToolsService.IsAdministrator() && AiHostsManager.HasManagedBlock())
            AiHostsManager.ClearHostsEntries();

        // Сразу при запуске Nebula (если запущена от администратора) в фоне проверяем и чиним GeoDNS tr.rbxcdn.com
        if (Settings.AutoFixRobloxCdn && SystemToolsService.IsAdministrator())
            TriggerBackgroundRobloxCdnAutoFix();
    }

    private void EnsureServicePacksInitialized()
    {
        try
        {
            if (Settings.EnabledServicePacks.Count == 0)
                return;

            bool needsInit = !File.Exists(Lists.GeneralUserPath)
                || !File.ReadAllText(Lists.GeneralUserPath).Contains(DomainListsManager.PacksBeginMarker, StringComparison.Ordinal);

            if (needsInit)
            {
                var existingCustom = Lists.ReadCustomBypassDomains();
                Lists.SaveBypassDomains(Settings.EnabledServicePacks, existingCustom);
            }
        }
        catch
        {
            // Не блокируем запуск приложения при read-only диске
        }
    }

    public StrategyInfo GetSelectedStrategy()
    {
        var match = Strategies.FirstOrDefault(s => s.Id.Equals(Settings.SelectedStrategyId, StringComparison.OrdinalIgnoreCase));
        if (match is not null)
            return match;

        var fallback = Strategies.FirstOrDefault() ?? new StrategyInfo
        {
            Id = "none",
            Name = "Нет стратегий",
            Description = "Папка engine\\strategies пуста.",
            Category = "Ошибка",
            RawArguments = string.Empty
        };
        Settings.SelectedStrategyId = fallback.Id;
        return fallback;
    }

    public string GetActiveModeDisplayName()
    {
        if (Settings.LaunchMode == LaunchMode.SmartOrchestrator)
        {
            int count = Orchestrator.ResolveOrderedRecipes(Settings.Orchestrator).Count;
            return $"Умный оркестратор ({count})";
        }

        return GetSelectedStrategy().Name;
    }

    public void ReloadStrategies()
    {
        Strategies = Catalog.LoadAll(Settings.CustomStrategies);
        StrategiesChanged?.Invoke();
    }

    public void SaveSettings()
    {
        Store.Save(Settings);
        SettingsChanged?.Invoke();
    }

    public void NotifyToast(string message, bool isError = false) =>
        ToastRequested?.Invoke(message, isError);

    public async Task ToggleBypassAsync()
    {
        var state = Engine.CurrentStatus.State;
        if (state is EngineState.Running or EngineState.Starting)
        {
            Sentinel.NotifyUserIntent(false);
            await Engine.StopAsync();
            NotifyToast("Обход DPI остановлен.");
            return;
        }

        Sentinel.NotifyUserIntent(true);
        await StartActiveModeAsync();
    }

    public async Task ApplyScenarioAsync(string scenarioId)
    {
        var scenario = ScenarioProfiles.All.FirstOrDefault(s => s.Id.Equals(scenarioId, StringComparison.OrdinalIgnoreCase));
        if (scenario is null)
            return;

        scenario.Apply(Settings);
        SaveSettings();

        if (Engine.CurrentStatus.State == EngineState.Running)
            await RestartIfRunningAsync();
        else
            NotifyToast($"Активирован сценарий: {scenario.Name}.");
    }

    public async Task StartActiveModeAsync()
    {
        bool startedOk;
        if (Settings.LaunchMode == LaunchMode.SmartOrchestrator)
        {
            var (ok, msg) = await Engine.StartSmartOrchestratorAsync(Settings);
            startedOk = ok;
            NotifyToast(msg, !ok);
        }
        else
        {
            var strategy = GetSelectedStrategy();
            var (ok, msg) = await Engine.StartAsync(strategy, Settings);
            startedOk = ok;
            NotifyToast(msg, !ok);
        }

        if (startedOk && Settings.AutoFixRobloxCdn)
            TriggerBackgroundRobloxCdnAutoFix();
    }

    private void TriggerBackgroundRobloxCdnAutoFix()
    {
        if (Interlocked.Exchange(ref _robloxAutoFixStarted, 1) != 0)
            return;

        _ = Task.Run(async () =>
        {
            try
            {
                var res = await RobloxCdnFixService.EnsureRobloxCdnFixedAsync(forceReprobe: false).ConfigureAwait(false);
                Engine.Log(res.Ok ? LogLevel.Info : LogLevel.Warning, "RobloxCDN", res.Message);
                if (res.Ok && res.Changed)
                    NotifyToast(res.Message);
            }
            catch
            {
                // Не прерываем работу обхода при временном отсутствии сети
            }
        });
    }

    public async Task<RobloxCdnFixResult> RunRobloxCdnFixAsync(bool forceReprobe = true)
    {
        var res = await RobloxCdnFixService.EnsureRobloxCdnFixedAsync(forceReprobe: forceReprobe);
        Engine.Log(res.Ok ? LogLevel.Info : LogLevel.Warning, "RobloxCDN", res.Message);
        NotifyToast(res.Message, !res.Ok);
        return res;
    }

    public async Task ActivateSmartOrchestratorAsync(bool startIfStopped = true)
    {
        Settings.LaunchMode = LaunchMode.SmartOrchestrator;
        SaveSettings();

        bool running = Engine.CurrentStatus.State == EngineState.Running;
        if (running || startIfStopped)
        {
            var (ok, msg) = await Engine.StartSmartOrchestratorAsync(Settings);
            NotifyToast(msg, !ok);
            if (ok && Settings.AutoFixRobloxCdn)
                TriggerBackgroundRobloxCdnAutoFix();
        }
        else
        {
            NotifyToast("Выбран режим: Умный оркестратор Nebula.");
        }
    }

    public async Task SelectAndApplyStrategyAsync(string strategyId, bool startIfStopped = false)
    {
        Settings.LaunchMode = LaunchMode.Preset;
        Settings.SelectedStrategyId = strategyId;
        SaveSettings();

        var strategy = GetSelectedStrategy();
        bool running = Engine.CurrentStatus.State == EngineState.Running;

        if (running || startIfStopped)
        {
            var (ok, msg) = await Engine.StartAsync(strategy, Settings);
            NotifyToast(msg, !ok);
            if (ok && Settings.AutoFixRobloxCdn)
                TriggerBackgroundRobloxCdnAutoFix();
        }
        else
        {
            NotifyToast($"Выбран пресет: {strategy.Name}");
        }
    }

    public async Task RestartIfRunningAsync()
    {
        if (Engine.CurrentStatus.State != EngineState.Running)
            return;

        if (Settings.LaunchMode == LaunchMode.SmartOrchestrator)
        {
            var (ok, msg) = await Engine.StartSmartOrchestratorAsync(Settings);
            NotifyToast(ok ? "Оркестратор перезапущен с новыми параметрами." : msg, !ok);
        }
        else
        {
            var (ok, msg) = await Engine.RestartAsync(GetSelectedStrategy(), Settings);
            NotifyToast(ok ? "Настройки применены (движок перезапущен)." : msg, !ok);
        }
    }

    public async Task ToggleTgProxyAsync()
    {
        var state = TgProxy.CurrentStatus.State;
        if (state is TgProxyState.Running or TgProxyState.Starting)
        {
            await TgProxy.StopAsync();
            NotifyToast("Telegram WS Proxy остановлен.");
            return;
        }

        await StartTgProxyAsync();
    }

    public async Task StartTgProxyAsync()
    {
        Settings.TelegramProxy.EnsureValidDefaults();
        Store.Save(Settings);
        var (ok, msg) = await TgProxy.StartAsync(Settings.TelegramProxy);
        NotifyToast(msg, !ok);
    }

    public async Task RestartTgProxyIfRunningAsync()
    {
        if (TgProxy.CurrentStatus.State != TgProxyState.Running)
            return;

        Settings.TelegramProxy.EnsureValidDefaults();
        var (ok, msg) = await TgProxy.RestartAsync(Settings.TelegramProxy);
        NotifyToast(ok ? "Telegram WS Proxy перезапущен с новыми настройками." : msg, !ok);
    }

    public async Task ToggleGeoProxyAsync()
    {
        var state = GeoProxy.CurrentStatus.State;
        if (state is GeoProxyState.Running or GeoProxyState.Searching)
        {
            await GeoProxy.StopAsync();
            NotifyToast("TikTok / Гео-обход выключен (системный PAC восстановлен).");
            return;
        }

        await StartGeoProxyAsync();
    }

    public async Task StartGeoProxyAsync()
    {
        Settings.GeoProxy.EnsureValidDefaults();
        Store.Save(Settings);
        var (ok, msg) = await GeoProxy.StartAsync(Settings.GeoProxy);
        NotifyToast(msg, !ok);
    }

    public async Task RestartGeoProxyIfRunningAsync()
    {
        if (GeoProxy.CurrentStatus.State != GeoProxyState.Running)
            return;

        Settings.GeoProxy.EnsureValidDefaults();
        var (ok, msg) = await GeoProxy.StartAsync(Settings.GeoProxy);
        NotifyToast(ok ? "TikTok / Гео-обход перезапущен с новыми параметрами." : msg, !ok);
    }

    public void OpenTikTokInBrowser()
    {
        try
        {
            Process.Start(new ProcessStartInfo("https://www.tiktok.com") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            NotifyToast($"Не удалось открыть браузер: {ex.Message}", isError: true);
        }
    }

    public void OpenTikTokIncognito()
    {
        try
        {
            var candidates = new (string Path, string Arg)[]
            {
                (Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Google", "Chrome", "Application", "chrome.exe"), "--incognito https://www.tiktok.com"),
                (Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Google", "Chrome", "Application", "chrome.exe"), "--incognito https://www.tiktok.com"),
                (Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Yandex", "YandexBrowser", "Application", "browser.exe"), "--incognito https://www.tiktok.com"),
                (Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft", "Edge", "Application", "msedge.exe"), "--inprivate https://www.tiktok.com"),
                (Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Microsoft", "Edge", "Application", "msedge.exe"), "--inprivate https://www.tiktok.com")
            };

            foreach (var (exe, arg) in candidates)
            {
                if (File.Exists(exe))
                {
                    Process.Start(new ProcessStartInfo(exe, arg) { UseShellExecute = true });
                    NotifyToast("TikTok открыт в режиме Инкогнито (без старых RU-кук).");
                    return;
                }
            }

            OpenTikTokInBrowser();
        }
        catch (Exception ex)
        {
            NotifyToast($"Не удалось запустить Инкогнито: {ex.Message}", isError: true);
        }
    }

    public string GetTgProxyLink()
    {
        Settings.TelegramProxy.EnsureValidDefaults();
        var status = TgProxy.CurrentStatus;
        var host = status.State == TgProxyState.Running
            ? status.ListenHost
            : (Settings.TelegramProxy.AllowLanAccess ? "0.0.0.0" : "127.0.0.1");
        var port = status.State == TgProxyState.Running ? status.ListenPort : Settings.TelegramProxy.Port;
        return MtProtoProtocol.BuildTelegramProxyLink(host, port, Settings.TelegramProxy.Secret);
    }

    public void OpenTgProxyInTelegram()
    {
        var link = GetTgProxyLink();
        try
        {
            Process.Start(new ProcessStartInfo(link) { UseShellExecute = true });
            NotifyToast("Открыт запрос подключения прокси в Telegram.");
        }
        catch (Exception ex)
        {
            NotifyToast($"Не удалось открыть tg://proxy: {ex.Message}. Скопируйте ссылку вручную.", isError: true);
        }
    }

    public async Task<bool> AddDomainToBypassAsync(string domain)
    {
        var clean = DomainListsManager.NormalizeDomainLines(domain).FirstOrDefault();
        if (string.IsNullOrWhiteSpace(clean))
            return false;

        var existing = Lists.ReadCustomBypassDomains();
        var merged = DomainListsManager.NormalizeDomainLines(existing + "\n" + clean);
        Lists.SaveBypassDomains(Settings.EnabledServicePacks, string.Join(Environment.NewLine, merged));
        SaveSettings();
        NotifyToast($"Домен {clean} добавлен в список обхода.");
        await RestartIfRunningAsync();
        return true;
    }

    public async Task<(bool Ok, string Message)> ApplySharedProfileAsync(string shareCode)
    {
        if (!ProfileShareCodec.TryDecode(shareCode, out var profile, out var err) || profile is null)
            return (false, err);

        Settings.LaunchMode = profile.LaunchMode;
        Settings.ActiveScenarioId = profile.ActiveScenarioId;
        Settings.SelectedStrategyId = profile.SelectedStrategyId;
        Settings.GameFilterMode = profile.GameFilterMode;
        Settings.GameFilterTcpPorts = StrategyCatalog.IsValidPortRange(profile.GameFilterTcpPorts) ? profile.GameFilterTcpPorts : "1024-65535";
        Settings.GameFilterUdpPorts = StrategyCatalog.IsValidPortRange(profile.GameFilterUdpPorts) ? profile.GameFilterUdpPorts : "1024-65535";
        Settings.YoutubeWsMode = profile.YoutubeWsMode;
        Settings.IpSetMode = profile.IpSetMode;
        Settings.EnabledServicePacks = [.. profile.EnabledServicePacks];
        Settings.Orchestrator = profile.Orchestrator;
        Settings.Tuning = profile.Tuning;

        Lists.SetIpSetMode(Settings.IpSetMode);
        var mergedCustom = string.IsNullOrWhiteSpace(profile.CustomBypassDomains)
            ? Lists.ReadCustomBypassDomains()
            : profile.CustomBypassDomains;
        Lists.SaveBypassDomains(Settings.EnabledServicePacks, mergedCustom);

        SaveSettings();
        await RestartIfRunningAsync();
        return (true, "Профиль успешно импортирован и применён.");
    }

    /// <summary>Мастер «Настроить всё за 1 клик»: TCP Timestamps + Defender + DNS-кэш + запуск + проверка сервисов.</summary>
    public async Task<(bool Ok, string Summary)> RunAutoFixWizardAsync(Action<string>? onStep = null)
    {
        var notes = new List<string>();

        onStep?.Invoke("1/5 Включаю TCP Timestamps…");
        var (tsOk, tsChanged) = await SystemToolsService.EnsureTcpTimestampsEnabledAsync();
        notes.Add(tsOk ? (tsChanged ? "TCP Timestamps включены" : "TCP Timestamps OK") : "TCP Timestamps: нужны права админа");

        onStep?.Invoke("2/5 Проверяю исключение Windows Defender…");
        if (SystemToolsService.IsAdministrator())
        {
            if (!await SystemToolsService.IsDefenderExcludedAsync(Paths.AppRoot))
            {
                var (defOk, _) = await SystemToolsService.AddDefenderExclusionAsync(Paths.AppRoot);
                notes.Add(defOk ? "Defender исключение добавлено" : "Defender: пропущено");
            }
            else
            {
                notes.Add("Defender OK");
            }
        }

        onStep?.Invoke("3/6 Проверяю и чиню Roblox CDN (картинки/профили без VPN)…");
        var rbxFix = await RobloxCdnFixService.EnsureRobloxCdnFixedAsync(forceReprobe: false);
        Engine.Log(rbxFix.Ok ? LogLevel.Info : LogLevel.Warning, "RobloxCDN", rbxFix.Message);
        notes.Add(rbxFix.Ok ? (rbxFix.Changed ? $"Roblox CDN → {rbxFix.ResolvedIp}" : "Roblox CDN OK") : "Roblox CDN: требуется ручной тест");

        onStep?.Invoke("4/6 Очищаю DNS-кэш Windows…");
        await SystemToolsService.FlushDnsCacheAsync();
        notes.Add("DNS-кэш очищен");

        onStep?.Invoke("5/6 Запускаю Умный оркестратор Nebula…");
        if (SystemToolsService.IsAdministrator())
        {
            Settings.LaunchMode = LaunchMode.SmartOrchestrator;
            SaveSettings();
            Sentinel.NotifyUserIntent(true);
            var (engOk, engMsg) = await Engine.StartSmartOrchestratorAsync(Settings);
            notes.Add(engOk ? "Обход DPI активен" : engMsg);
        }
        else
        {
            notes.Add("Обход DPI: запустите от админа");
        }

        onStep?.Invoke("6/6 Проверяю YouTube, Discord, SoundCloud и Roblox…");
        await Task.Delay(700);
        var probes = await Probe.ProbeAllQuickTargetsAsync();
        int passed = probes.Count(p => p.Success);
        notes.Add($"Сервисы: {passed}/{probes.Count}");

        var summary = $"Мастер завершён: {string.Join(" · ", notes)}";
        NotifyToast(summary, isError: passed == 0);
        return (passed > 0, summary);
    }

    public void Dispose()
    {
        Sentinel.Dispose();
        GeoProxy.Dispose();
        TgProxy.Dispose();
        Engine.Dispose();
    }
}
