using System.Collections.Concurrent;
using Nebula.Core.Models;
using Nebula.Core.PacketEngine;
using Nebula.Core.SystemTools;

namespace Nebula.Core.Engine;

/// <summary>Уровень записи журнала Nebula.</summary>
public enum LogLevel
{
    Info,
    Engine,
    Warning,
    Error
}

/// <summary>Запись журнала работы движка и приложения.</summary>
public sealed record LogEntry(DateTimeOffset Timestamp, LogLevel Level, string Source, string Message);

/// <summary>Текущее состояние движка обхода DPI.</summary>
public enum EngineState
{
    Stopped,
    Starting,
    Running,
    Stopping,
    Faulted
}

/// <summary>Снимок состояния движка для UI.</summary>
public sealed record EngineStatusSnapshot(
    EngineState State,
    StrategyInfo? ActiveStrategy,
    int? ProcessId,
    DateTimeOffset? StartedAt,
    string? LastError,
    string? CommandPreview);

/// <summary>
/// Управляет жизненным циклом нативного C# пакетного движка NebulaPacketSession (WinDivert 2.2),
/// потокобезопасным журналом, телеметрией адаптивного оркестратора и живым потоком SNI.
/// Работает полностью внутри Nebula.exe без сторонних дочерних процессов, Cygwin и Lua.
/// </summary>
public sealed class ZapretEngineService : IDisposable
{
    private const int MaxLogEntries = 2000;

    private readonly NebulaPaths _paths;
    private readonly StrategyCatalog _catalog;
    private readonly OrchestratorBuilder _orchestrator;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly ConcurrentQueue<LogEntry> _logs = new();
    private readonly ConcurrentQueue<OrchestratorEvent> _orchestratorEvents = new();

    private NebulaPacketSession? _session;
    private EngineState _state = EngineState.Stopped;
    private StrategyInfo? _activeStrategy;
    private DateTimeOffset? _startedAt;
    private string? _lastError;
    private string? _lastCommandPreview;
    private bool _disposed;

    public event Action<EngineStatusSnapshot>? StatusChanged;
    public event Action<LogEntry>? LogAdded;
    public event Action<OrchestratorEvent>? OrchestratorEventAdded;
    public event Action<string>? SniObserved;

    public ZapretEngineService(NebulaPaths paths, StrategyCatalog catalog)
    {
        _paths = paths;
        _catalog = catalog;
        _orchestrator = new OrchestratorBuilder(paths);
    }

    public IReadOnlyList<OrchestratorEvent> GetOrchestratorEvents() => _orchestratorEvents.ToArray();

    public IReadOnlyList<LearnedDomainEntry> GetLearnedDomains() =>
        _session?.GetLearnedDomains() ?? [];

    public PacketEngineMetrics GetPacketMetrics() =>
        _session?.GetMetrics() ?? default;

    public void ClearOrchestratorEvents()
    {
        while (_orchestratorEvents.TryDequeue(out _)) { }
        _session?.ClearOrchestratorState();
    }

    public EngineStatusSnapshot CurrentStatus => new(
        _state,
        _activeStrategy,
        _session is not null ? Environment.ProcessId : null,
        _startedAt,
        _lastError,
        _lastCommandPreview);

    public IReadOnlyList<LogEntry> GetLogs() => _logs.ToArray();

    public void ClearLogs()
    {
        while (_logs.TryDequeue(out _)) { }
    }

    public void Log(LogLevel level, string source, string message)
    {
        var clean = string.IsNullOrWhiteSpace(message) ? string.Empty : message.TrimEnd();
        var entry = new LogEntry(DateTimeOffset.Now, level, source, clean);
        _logs.Enqueue(entry);
        while (_logs.Count > MaxLogEntries && _logs.TryDequeue(out _)) { }
        LogAdded?.Invoke(entry);
    }

    /// <summary>Запускает нативный умный адаптивный оркестратор Nebula v3.0.</summary>
    public async Task<(bool Ok, string Message)> StartSmartOrchestratorAsync(
        NebulaSettings settings,
        CancellationToken cancellationToken = default)
    {
        var compiled = _orchestrator.Build(settings);
        return await StartCompiledAsync(compiled, settings, cancellationToken).ConfigureAwait(false);
    }

    public async Task<(bool Ok, string Message)> StartAsync(
        StrategyInfo strategy,
        NebulaSettings settings,
        CancellationToken cancellationToken = default)
    {
        var compiled = _catalog.Compile(strategy, settings);
        return await StartCompiledAsync(compiled, settings, cancellationToken).ConfigureAwait(false);
    }

    public async Task<(bool Ok, string Message)> RestartAsync(
        StrategyInfo strategy,
        NebulaSettings settings,
        CancellationToken cancellationToken = default)
    {
        await StopAsync().ConfigureAwait(false);
        return await StartAsync(strategy, settings, cancellationToken).ConfigureAwait(false);
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            StopInternal();
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<(bool Ok, string Message)> StartCompiledAsync(
        CompiledStrategy compiled,
        NebulaSettings settings,
        CancellationToken cancellationToken)
    {
        var strategy = compiled.Strategy;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            StopInternal();

            if (!File.Exists(_paths.WinDivertDllPath) || !File.Exists(_paths.WinDivertSysPath))
            {
                var err = $"Не найден драйвер WinDivert ({_paths.WinDivertDllPath}). Распакуйте весь архив с папкой engine целиком и проверьте карантин Windows Defender.";
                SetFault(err);
                return (false, err);
            }

            if (!SystemToolsService.IsAdministrator())
            {
                var err = "Для запуска обхода DPI требуются права администратора (драйвер ядра WinDivert).";
                SetFault(err);
                return (false, err);
            }

            if (settings.AutoEnableTcpTimestamps && strategy.UsesTcpTimestamps)
            {
                var (_, changed) = await SystemToolsService.EnsureTcpTimestampsEnabledAsync(cancellationToken).ConfigureAwait(false);
                if (changed)
                    Log(LogLevel.Info, "Nebula", "Автоматически включены TCP Timestamps для выбранного профиля.");
            }

            _state = EngineState.Starting;
            _activeStrategy = strategy;
            _lastError = null;
            _lastCommandPreview = compiled.CommandPreview;
            EmitStatus();

            // Загружаем сверхбыстрые индексы доменов (Trie) и IPv4 CIDR (бинарный поиск)
            var bypassDomains = new DomainSuffixTrie();
            bypassDomains.AddFromFile(Path.Combine(_paths.ListsDir, "list-general.txt"));
            bypassDomains.AddFromFile(Path.Combine(_paths.ListsDir, "list-general-user.txt"));

            var googleDomains = new DomainSuffixTrie();
            googleDomains.AddFromFile(Path.Combine(_paths.ListsDir, "list-google.txt"));

            var excludeDomains = new DomainSuffixTrie();
            excludeDomains.AddFromFile(Path.Combine(_paths.ListsDir, "list-exclude.txt"));
            excludeDomains.AddFromFile(Path.Combine(_paths.ListsDir, "list-exclude-user.txt"));

            var ipsetAllPath = Path.Combine(_paths.ListsDir, "ipset-all.txt");
            var bypassIps = Ipv4RangeIndex.LoadFromFiles(treatEmptyAsAny: true, ipsetAllPath);
            var excludeIps = Ipv4RangeIndex.LoadFromFiles(
                treatEmptyAsAny: false,
                Path.Combine(_paths.ListsDir, "ipset-exclude.txt"),
                Path.Combine(_paths.ListsDir, "ipset-exclude-user.txt"));

            Log(LogLevel.Info, "NebulaEngine",
                $"Индексы загружены: доменов={bypassDomains.Count + googleDomains.Count}, исключений={excludeDomains.Count}, " +
                $"IPSet={(bypassIps.MatchAll ? "Any" : bypassIps.RangeCount.ToString("N0") + " диапазонов")}.");

            var session = new NebulaPacketSession(
                compiled.SessionConfig,
                bypassDomains,
                googleDomains,
                excludeDomains,
                bypassIps,
                excludeIps,
                Log,
                OnOrchestratorEvent,
                sni => SniObserved?.Invoke(sni));

            session.Faulted += err =>
            {
                _state = EngineState.Faulted;
                _lastError = err;
                _startedAt = null;
                EmitStatus();
            };

            var (ok, msg) = session.Start(_paths.WinDivertDllPath);
            if (!ok)
            {
                session.Dispose();
                SetFault(msg);
                return (false, msg);
            }

            _session = session;
            _state = EngineState.Running;
            _startedAt = DateTimeOffset.Now;
            EmitStatus();

            Log(LogLevel.Info, "NebulaEngine", $"Запущен нативный движок Nebula v3.0: {strategy.Name}");
            return (true, $"Обход запущен: {strategy.Name}");
        }
        catch (Exception ex)
        {
            var err = $"Ошибка запуска движка: {ex.GetBaseException().Message}";
            SetFault(err);
            return (false, err);
        }
        finally
        {
            _gate.Release();
        }
    }

    private void OnOrchestratorEvent(OrchestratorEvent ev)
    {
        _orchestratorEvents.Enqueue(ev);
        while (_orchestratorEvents.Count > 300 && _orchestratorEvents.TryDequeue(out _)) { }
        OrchestratorEventAdded?.Invoke(ev);
        Log(LogLevel.Engine, "Orchestrator", ev.Message);
    }

    private void StopInternal()
    {
        if (_session is null && _state == EngineState.Stopped)
            return;

        _state = EngineState.Stopping;
        EmitStatus();

        var session = Interlocked.Exchange(ref _session, null);
        if (session is not null)
        {
            var m = session.GetMetrics();
            session.Dispose();
            Log(LogLevel.Info, "NebulaEngine",
                $"Нативный движок остановлен. Пакетов обработано: {m.PacketsProcessed:N0}, десинхронизировано: {m.PacketsDesynced:N0}, фейков: {m.FakePacketsInjected:N0}.");
        }

        _startedAt = null;
        _state = EngineState.Stopped;
        EmitStatus();
    }

    private void SetFault(string error)
    {
        _state = EngineState.Faulted;
        _lastError = error;
        _startedAt = null;
        Log(LogLevel.Error, "NebulaEngine", error);
        EmitStatus();
    }

    private void EmitStatus() => StatusChanged?.Invoke(CurrentStatus);

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        StopInternal();
        _gate.Dispose();
    }
}
