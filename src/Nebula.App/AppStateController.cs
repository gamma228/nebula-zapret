using System.Diagnostics;
using System.IO;
using Nebula.Core.Diagnostics;
using Nebula.Core.Engine;
using Nebula.Core.Models;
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
    public NebulaSentinelService Sentinel { get; }
    public DomainListsManager Lists { get; }
    public NetworkProbeService Probe { get; }
    public EnvironmentAuditor Auditor { get; }

    public IReadOnlyList<StrategyInfo> Strategies { get; private set; }

    public event Action? StrategiesChanged;
    public event Action? SettingsChanged;
    public event Action<string, bool>? ToastRequested;

    public AppStateController(NebulaPaths paths, SettingsStore store, NebulaSettings settings)
    {
        Paths = paths;
        Store = store;
        Settings = settings;
        Settings.TelegramProxy.EnsureValidDefaults();
        Catalog = new StrategyCatalog(paths);
        Orchestrator = new OrchestratorBuilder(paths);
        Engine = new ZapretEngineService(paths, Catalog);
        TgProxy = new TgWsProxyService((lvl, src, msg) => Engine.Log(lvl, src, msg));
        Sentinel = new NebulaSentinelService(
            Engine,
            () => Settings.EnableSentinelAutoHeal,
            () => StartActiveModeAsync(),
            () => TgProxy.RefreshAfterNetworkChangeAsync());
        Sentinel.RecoveryTriggered += msg => NotifyToast(msg);
        Lists = new DomainListsManager(paths);
        Probe = new NetworkProbeService();
        Auditor = new EnvironmentAuditor(paths);

        Strategies = Catalog.LoadAll(Settings.CustomStrategies);
        Settings.IpSetMode = Lists.DetectIpSetMode();
        EnsureServicePacksInitialized();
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
        if (Settings.LaunchMode == LaunchMode.SmartOrchestrator)
        {
            var (ok, msg) = await Engine.StartSmartOrchestratorAsync(Settings);
            NotifyToast(msg, !ok);
        }
        else
        {
            var strategy = GetSelectedStrategy();
            var (ok, msg) = await Engine.StartAsync(strategy, Settings);
            NotifyToast(msg, !ok);
        }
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

    public void Dispose()
    {
        Sentinel.Dispose();
        TgProxy.Dispose();
        Engine.Dispose();
    }
}
