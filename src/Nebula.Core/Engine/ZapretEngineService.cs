using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using Nebula.Core.Models;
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
/// Управляет жизненным циклом процесса winws2.exe под Windows Job Object,
/// собирает вывод stdout/stderr в потокобезопасный журнал и диагностирует сбои запуска.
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
    private readonly ConcurrentDictionary<string, LearnedDomainEntry> _learnedDomains = new(StringComparer.OrdinalIgnoreCase);

    private ProcessJob? _job;
    private Process? _process;
    private EngineState _state = EngineState.Stopped;
    private StrategyInfo? _activeStrategy;
    private DateTimeOffset? _startedAt;
    private string? _lastError;
    private string? _lastCommandPreview;
    private bool _intentionalStop;
    private bool _disposed;

    public event Action<EngineStatusSnapshot>? StatusChanged;
    public event Action<LogEntry>? LogAdded;
    public event Action<OrchestratorEvent>? OrchestratorEventAdded;

    public ZapretEngineService(NebulaPaths paths, StrategyCatalog catalog)
    {
        _paths = paths;
        _catalog = catalog;
        _orchestrator = new OrchestratorBuilder(paths);
    }

    public IReadOnlyList<OrchestratorEvent> GetOrchestratorEvents() => _orchestratorEvents.ToArray();

    public IReadOnlyList<LearnedDomainEntry> GetLearnedDomains() =>
        _learnedDomains.Values.OrderByDescending(d => d.UpdatedAt).ToList();

    public void ClearOrchestratorEvents()
    {
        while (_orchestratorEvents.TryDequeue(out _)) { }
        _learnedDomains.Clear();
    }

    public EngineStatusSnapshot CurrentStatus => new(
        _state,
        _activeStrategy,
        TryGetPid(_process),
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
        var sanitized = SanitizeMessage(message);
        var entry = new LogEntry(DateTimeOffset.Now, level, source, sanitized);
        _logs.Enqueue(entry);
        while (_logs.Count > MaxLogEntries && _logs.TryDequeue(out _)) { }
        LogAdded?.Invoke(entry);

        if (source.Equals("winws2", StringComparison.OrdinalIgnoreCase)
            && OrchestratorBuilder.TryParseLogLine(sanitized) is { } orchEvent)
        {
            _orchestratorEvents.Enqueue(orchEvent);
            while (_orchestratorEvents.Count > 300 && _orchestratorEvents.TryDequeue(out _)) { }

            if (!string.IsNullOrWhiteSpace(orchEvent.Host) && orchEvent.StrategyNumber is { } num)
            {
                bool locked = orchEvent.Kind == "success";
                _learnedDomains[orchEvent.Host] = new LearnedDomainEntry(orchEvent.Host, num, locked, orchEvent.Timestamp);
            }

            OrchestratorEventAdded?.Invoke(orchEvent);
        }
    }

    /// <summary>Запускает умный адаптивный оркестратор Nebula согласно настройкам settings.Orchestrator.</summary>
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

    private async Task<(bool Ok, string Message)> StartCompiledAsync(
        CompiledStrategy compiled,
        NebulaSettings settings,
        CancellationToken cancellationToken)
    {
        var strategy = compiled.Strategy;
        _learnedDomains.Clear();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await StopInternalAsync().ConfigureAwait(false);

            if (!File.Exists(_paths.WinWs2Path))
            {
                var err = $"Не найден движок winws2.exe ({_paths.WinWs2Path}). Распакуйте весь архив с папкой engine целиком и проверьте, не удалил ли файл Windows Defender.";
                SetFault(err);
                return (false, err);
            }

            if (!File.Exists(_paths.WinDivertSysPath) || !File.Exists(_paths.WinDivertDllPath))
            {
                var err = "Отсутствуют файлы драйвера WinDivert (WinDivert.dll / WinDivert64.sys) в engine\\bin.";
                SetFault(err);
                return (false, err);
            }

            if (!SystemToolsService.IsAdministrator())
            {
                var err = "Для запуска драйвера WinDivert требуются права администратора. Нажмите «Перезапустить от администратора».";
                SetFault(err);
                return (false, err);
            }

            _state = EngineState.Starting;
            _activeStrategy = strategy;
            _lastError = null;
            _intentionalStop = false;
            NotifyStatus();

            if (settings.AutoEnableTcpTimestamps && strategy.UsesTcpTimestamps)
            {
                var ts = await SystemToolsService.EnsureTcpTimestampsEnabledAsync(cancellationToken).ConfigureAwait(false);
                if (ts.Changed)
                    Log(LogLevel.Info, "System", "Включены TCP Timestamps (требуется для стратегий с tcp_ts).");
            }

            _lastCommandPreview = compiled.CommandPreview;

            Log(LogLevel.Info, "Nebula", $"Запуск: «{strategy.Name}» (GameFilter: {settings.GameFilterMode}, YouTube WS: {settings.YoutubeWsMode}, IPSet: {settings.IpSetMode})");

            var psi = new ProcessStartInfo
            {
                FileName = compiled.ExecutablePath,
                WorkingDirectory = compiled.WorkingDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            foreach (var arg in compiled.Arguments)
                psi.ArgumentList.Add(arg);

            var earlyStderr = new List<string>();
            var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };

            proc.OutputDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data))
                    Log(LogLevel.Engine, "winws2", e.Data);
            };

            proc.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data))
                {
                    lock (earlyStderr)
                    {
                        if (earlyStderr.Count < 20)
                            earlyStderr.Add(e.Data);
                    }

                    Log(LogLevel.Warning, "winws2", e.Data);
                }
            };

            proc.Exited += (_, _) => HandleUnexpectedExit(proc);

            try
            {
                if (!proc.Start())
                {
                    proc.Dispose();
                    SetFault("Не удалось создать процесс winws2.exe.");
                    return (false, _lastError!);
                }
            }
            catch (Win32Exception ex)
            {
                proc.Dispose();
                var err = ex.NativeErrorCode == 740
                    ? "Требуются права администратора для запуска winws2.exe."
                    : $"Ошибка запуска winws2.exe: {ex.Message}";
                SetFault(err);
                return (false, err);
            }

            _job?.Dispose();
            _job = new ProcessJob();
            _job.TryAssign(proc);

            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            _process = proc;

            // Ждём 700 мс, чтобы убедиться, что winws2.exe не упал сразу на разборе аргументов или загрузке WinDivert.
            await Task.Delay(700, cancellationToken).ConfigureAwait(false);

            if (proc.HasExited)
            {
                int code = proc.ExitCode;
                string detail;
                lock (earlyStderr)
                {
                    detail = earlyStderr.Count > 0 ? string.Join(" | ", earlyStderr.Take(3)) : $"код выхода {code}";
                }

                var err = $"winws2.exe завершился сразу после запуска ({detail}).";
                SetFault(err);
                return (false, err);
            }

            _state = EngineState.Running;
            _startedAt = DateTimeOffset.Now;
            Log(LogLevel.Info, "Nebula", $"Движок активен (PID {proc.Id}).");
            NotifyStatus();
            return (true, $"Стратегия «{strategy.Name}» запущена.");
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await StopInternalAsync().ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<(bool Ok, string Message)> RestartAsync(
        StrategyInfo strategy,
        NebulaSettings settings,
        CancellationToken cancellationToken = default)
    {
        return await StartAsync(strategy, settings, cancellationToken).ConfigureAwait(false);
    }

    private async Task StopInternalAsync()
    {
        var proc = _process;
        _process = null;
        _intentionalStop = true;

        if (proc is not null)
        {
            _state = EngineState.Stopping;
            NotifyStatus();

            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    await proc.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
                }
            }
            catch
            {
                // Игнорируем гонку при уже завершившемся процессе.
            }
            finally
            {
                proc.Dispose();
            }

            Log(LogLevel.Info, "Nebula", "Движок winws2.exe остановлен.");
        }

        _job?.Dispose();
        _job = null;
        _startedAt = null;
        _state = EngineState.Stopped;
        NotifyStatus();
    }

    private void HandleUnexpectedExit(Process exited)
    {
        if (_intentionalStop || !ReferenceEquals(_process, exited))
            return;

        int exitCode = 0;
        try { exitCode = exited.ExitCode; } catch { }

        _process = null;
        _startedAt = null;
        _state = EngineState.Faulted;
        _lastError = $"winws2.exe неожиданно завершился (код {exitCode}). Проверьте журнал и конфликтующие службы.";
        Log(LogLevel.Error, "Nebula", _lastError);
        NotifyStatus();
    }

    private void SetFault(string message)
    {
        _state = EngineState.Faulted;
        _lastError = message;
        _startedAt = null;
        Log(LogLevel.Error, "Nebula", message);
        NotifyStatus();
    }

    private void NotifyStatus() => StatusChanged?.Invoke(CurrentStatus);

    private static int? TryGetPid(Process? process)
    {
        if (process is null)
            return null;

        try { return process.HasExited ? null : process.Id; }
        catch { return null; }
    }

    private static string SanitizeMessage(string message)
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(userProfile) && message.Contains(userProfile, StringComparison.OrdinalIgnoreCase))
            return message.Replace(userProfile, "%USERPROFILE%", StringComparison.OrdinalIgnoreCase);

        return message;
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _intentionalStop = true;
        try
        {
            if (_process is not null && !_process.HasExited)
                _process.Kill(entireProcessTree: true);
        }
        catch { }

        _process?.Dispose();
        _job?.Dispose();
        _gate.Dispose();
    }
}
