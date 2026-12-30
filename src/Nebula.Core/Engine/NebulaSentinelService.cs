using System.Net.NetworkInformation;

namespace Nebula.Core.Engine;

/// <summary>
/// Nebula Sentinel — фоновый сторож стабильности:
/// 1) отслеживает пробуждение Windows из сна (PowerModeChanged);
/// 2) отслеживает смену/восстановление сети (NetworkAvailabilityChanged);
/// 3) автоматически перезапускает движок при неожиданном сбое (Faulted), если защита активна.
/// </summary>
public sealed class NebulaSentinelService : IDisposable
{
    private readonly ZapretEngineService _engine;
    private readonly Func<bool> _isEnabled;
    private readonly Func<Task> _recoverAction;
    private readonly Func<Task>? _secondaryRecoverAction;

    private DateTimeOffset _lastRecovery = DateTimeOffset.MinValue;
    private DateTimeOffset _lastSecondaryRecovery = DateTimeOffset.MinValue;
    private bool _userWantsRunning;
    private bool _disposed;

    public int RecoveryCount { get; private set; }
    public event Action<string>? RecoveryTriggered;

    public NebulaSentinelService(
        ZapretEngineService engine,
        Func<bool> isEnabled,
        Func<Task> recoverAction,
        Func<Task>? secondaryRecoverAction = null)
    {
        _engine = engine;
        _isEnabled = isEnabled;
        _recoverAction = recoverAction;
        _secondaryRecoverAction = secondaryRecoverAction;

        _engine.StatusChanged += OnStatusChanged;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
    }

    public void NotifyUserIntent(bool shouldRun) => _userWantsRunning = shouldRun;

    /// <summary>Вызывается из окна приложения при пробуждении Windows из сна.</summary>
    public void NotifySystemResume()
    {
        if (_secondaryRecoverAction is not null && _isEnabled())
            _ = RunSecondaryRecoveryAsync("выход ПК из режима сна");

        if (_userWantsRunning && _isEnabled())
            _ = TriggerRecoveryAsync("выход ПК из режима сна");
    }

    private void OnStatusChanged(EngineStatusSnapshot status)
    {
        if (status.State == EngineState.Running)
            _userWantsRunning = true;
        else if (status.State == EngineState.Stopped)
            _userWantsRunning = false;
        else if (status.State == EngineState.Faulted && _userWantsRunning && _isEnabled())
            _ = TriggerRecoveryAsync("аварийное завершение процесса");
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (e.IsAvailable && _isEnabled())
        {
            if (_secondaryRecoverAction is not null)
                _ = RunSecondaryRecoveryAsync("восстановление сетевого подключения");

            // НЕ перезапускаем уже живой и исправно работающий WinDivert-движок при случайных событиях Windows
            // (DHCP-обновление, виртуальные адаптеры, Wi-Fi роуминг) — перезапуск рвал активные соединения!
            if (_userWantsRunning && _engine.CurrentStatus.State != EngineState.Running)
                _ = TriggerRecoveryAsync("восстановление сетевого подключения");
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        // Срабатывает при включении/выключении VPN, смене IP или переключении адаптера:
        // сбрасываем протухшие зомби-сокеты TG Proxy (WS pool + HTTP/2 lanes), НЕ трогая активный WinDivert-движок!
        if (_secondaryRecoverAction is not null && _isEnabled())
            _ = RunSecondaryRecoveryAsync("смена сетевого интерфейса / VPN");
    }

    private async Task RunSecondaryRecoveryAsync(string reason)
    {
        if (_disposed || _secondaryRecoverAction is null)
            return;

        var now = DateTimeOffset.Now;
        if (now - _lastSecondaryRecovery < TimeSpan.FromSeconds(5))
            return;
        _lastSecondaryRecovery = now;

        try
        {
            await Task.Delay(2000).ConfigureAwait(false);
            if (!_disposed && _isEnabled())
                await _secondaryRecoverAction().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _engine.Log(LogLevel.Warning, "Sentinel", $"Сбой перепрогрева TG Proxy ({reason}): {ex.GetBaseException().Message}");
        }
    }

    private async Task TriggerRecoveryAsync(string reason)
    {
        if (_disposed)
            return;

        // Анти-дребезг: не чаще 1 раза в 15 секунд
        var now = DateTimeOffset.Now;
        if (now - _lastRecovery < TimeSpan.FromSeconds(15))
            return;

        _lastRecovery = now;
        await Task.Delay(2500).ConfigureAwait(false);
        if (_disposed || !_userWantsRunning || !_isEnabled())
            return;

        RecoveryCount++;
        var msg = $"Nebula Sentinel: автовосстановление обхода ({reason}).";
        _engine.Log(LogLevel.Info, "Sentinel", msg);
        RecoveryTriggered?.Invoke(msg);

        try
        {
            await _recoverAction().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _engine.Log(LogLevel.Warning, "Sentinel", $"Сбой автовосстановления: {ex.GetBaseException().Message}");
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _engine.StatusChanged -= OnStatusChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
    }
}
