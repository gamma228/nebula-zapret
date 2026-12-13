using Nebula.Core.Diagnostics;
using Nebula.Core.Engine;
using Nebula.Core.Models;

namespace Nebula.App;

/// <summary>Единый контроллер состояния Nebula 2.0, разделяемый между вкладками и треем.</summary>
public sealed class AppStateController : IDisposable
{
    public NebulaPaths Paths { get; }
    public SettingsStore Store { get; }
    public NebulaSettings Settings { get; }
    public StrategyCatalog Catalog { get; }
    public OrchestratorBuilder Orchestrator { get; }
    public ZapretEngineService Engine { get; }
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
        Catalog = new StrategyCatalog(paths);
        Orchestrator = new OrchestratorBuilder(paths);
        Engine = new ZapretEngineService(paths, Catalog);
        Sentinel = new NebulaSentinelService(
            Engine,
            () => Settings.EnableSentinelAutoHeal,
            () => StartActiveModeAsync());
        Sentinel.RecoveryTriggered += msg => NotifyToast(msg);
        Lists = new DomainListsManager(paths);
        Probe = new NetworkProbeService();
        Auditor = new EnvironmentAuditor(paths);

        Strategies = Catalog.LoadAll(Settings.CustomStrategies);
        Settings.IpSetMode = Lists.DetectIpSetMode();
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

    public void Dispose()
    {
        Sentinel.Dispose();
        Engine.Dispose();
    }
}
