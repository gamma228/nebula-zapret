using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Nebula.App.Theme;
using Nebula.Core.Engine;
using Nebula.Core.Models;
using Nebula.Core.SystemTools;

namespace Nebula.App.Views;

public partial class SystemView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;
    private UpdateReleaseInfo? _latestRelease;
    private StagedUpdate? _stagedUpdate;
    private CancellationTokenSource? _downloadCts;
    private bool _suppress;

    public SystemView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;
        UpdateTitleText.Text = $"Обновление Nebula (текущая v{UpdateService.GetCurrentVersionString()})";
        AboutTitleText.Text = $"О программе Nebula v{UpdateService.GetCurrentVersionString()}";
        SyncControls();
        Loaded += async (_, _) => await RefreshDefenderStatusAsync();
    }

    private void SyncControls()
    {
        _suppress = true;
        SentinelToggle.IsChecked = _controller.Settings.EnableSentinelAutoHeal;
        AutoBypassToggle.IsChecked = _controller.Settings.AutoStartBypassOnLaunch;
        TrayOnCloseToggle.IsChecked = _controller.Settings.MinimizeToTrayOnClose;
        AutoTsToggle.IsChecked = _controller.Settings.AutoEnableTcpTimestamps;
        AutoFixRobloxToggle.IsChecked = _controller.Settings.AutoFixRobloxCdn;
        StartMinimizedToggle.IsChecked = _controller.Settings.StartMinimized;
        ThemeCombo.SelectedIndex = _controller.Settings.Theme == NebulaTheme.Graphite ? 1 : 0;
        GamePortsBox.Text = _controller.Settings.GameFilterTcpPorts;
        _suppress = false;
    }

    private async void OnCheckUpdateClick(object sender, RoutedEventArgs e)
    {
        CheckUpdateBtn.IsEnabled = false;
        CheckUpdateBtn.Content = "Проверяю…";
        try
        {
            var (ok, release, msg) = await _controller.Updater.CheckForUpdateAsync();
            _latestRelease = release;
            UpdateStatusText.Text = msg;

            bool hasNewer = ok && release is { IsNewerThanCurrent: true };
            bool alreadyStagedSame = _stagedUpdate is not null && release is not null
                && string.Equals(_stagedUpdate.Release.TagName, release.TagName, StringComparison.OrdinalIgnoreCase);

            InstallUpdateBtn.Visibility = hasNewer && !alreadyStagedSame ? Visibility.Visible : Visibility.Collapsed;
            ApplyNowBtn.Visibility = alreadyStagedSame ? Visibility.Visible : Visibility.Collapsed;
            ApplyOnExitBtn.Visibility = alreadyStagedSame ? Visibility.Visible : Visibility.Collapsed;

            if (hasNewer && !string.IsNullOrWhiteSpace(release!.ReleaseNotes))
            {
                UpdateNotesBox.Text = FormatReleaseNotesPreview(release.ReleaseNotes);
                UpdateNotesBox.Visibility = Visibility.Visible;
            }
            else
            {
                UpdateNotesBox.Visibility = Visibility.Collapsed;
            }

            _controller.NotifyToast(msg, !ok);
        }
        finally
        {
            CheckUpdateBtn.Content = "Проверить обновления";
            CheckUpdateBtn.IsEnabled = true;
        }
    }

    private async void OnInstallUpdateClick(object sender, RoutedEventArgs e)
    {
        if (_latestRelease is null)
            return;

        // ВАЖНО: НИКОГДА не останавливаем обход DPI и Telegram Proxy во время скачивания!
        // Игры, звонки в Discord и сама загрузка с GitHub продолжают работать без обрыва.
        _downloadCts?.Cancel();
        _downloadCts?.Dispose();
        _downloadCts = new CancellationTokenSource();

        InstallUpdateBtn.Visibility = Visibility.Collapsed;
        ApplyNowBtn.Visibility = Visibility.Collapsed;
        ApplyOnExitBtn.Visibility = Visibility.Collapsed;
        CheckUpdateBtn.IsEnabled = false;
        CancelUpdateBtn.IsEnabled = true;
        CancelUpdateBtn.Visibility = Visibility.Visible;
        UpdateProgressBar.Value = 0;
        UpdateProgressBar.Visibility = Visibility.Visible;

        try
        {
            var (ok, staged, msg) = await _controller.Updater.StageUpdateAsync(
                _latestRelease,
                _controller.Paths,
                p => Dispatcher.BeginInvoke(() =>
                {
                    UpdateProgressBar.Value = p.Percent;
                    UpdateStatusText.Text = p.StatusText;
                }),
                _downloadCts.Token);

            UpdateStatusText.Text = msg;
            _controller.NotifyToast(msg, !ok);

            if (!ok || staged is null)
            {
                InstallUpdateBtn.Visibility = Visibility.Visible;
                UpdateProgressBar.Visibility = Visibility.Collapsed;
                return;
            }

            UpdateService.CleanupStagedUpdate(_stagedUpdate);
            _stagedUpdate = staged;
            UpdateProgressBar.Value = 100;

            bool isBypassRunning = _controller.Engine.CurrentStatus.State == EngineState.Running;
            bool isTgRunning = _controller.TgProxy.CurrentStatus.State == Nebula.Core.Telegram.TgProxyState.Running;

            if (!isBypassRunning && !isTgRunning)
            {
                // Если обход сейчас выключен — сразу ставим и перезапускаемся за ~1 сек!
                await ApplyStagedNowAsync(staged, autoStartBypass: false, autoStartTg: false);
            }
            else
            {
                // Обход или Telegram Proxy активны (идёт игра или звонок в Discord): не обрываем!
                // Даём выбрать мгновенный перезапуск (~1 сек с автовозвратом) или установку после закрытия.
                UpdateStatusText.Text = $"Обновление {staged.Release.TagName} скачано и проверено (SHA-256 OK). Обход DPI и Discord не остановлены — выберите, когда применить:";
                ApplyNowBtn.Visibility = Visibility.Visible;
                ApplyOnExitBtn.Visibility = Visibility.Visible;
            }
        }
        finally
        {
            CancelUpdateBtn.Visibility = Visibility.Collapsed;
            CheckUpdateBtn.IsEnabled = true;
            _downloadCts?.Dispose();
            _downloadCts = null;
        }
    }

    private void OnCancelUpdateClick(object sender, RoutedEventArgs e)
    {
        _downloadCts?.Cancel();
        CancelUpdateBtn.IsEnabled = false;
        UpdateStatusText.Text = "Отменяю скачивание…";
    }

    private async void OnApplyNowClick(object sender, RoutedEventArgs e)
    {
        if (_stagedUpdate is null)
            return;

        ApplyNowBtn.IsEnabled = false;
        ApplyOnExitBtn.IsEnabled = false;
        bool wasBypassRunning = _controller.Engine.CurrentStatus.State == EngineState.Running;
        bool wasTgRunning = _controller.TgProxy.CurrentStatus.State == Nebula.Core.Telegram.TgProxyState.Running;
        await ApplyStagedNowAsync(_stagedUpdate, wasBypassRunning, wasTgRunning);
    }

    private void OnApplyOnExitClick(object sender, RoutedEventArgs e)
    {
        if (_stagedUpdate is null)
            return;

        _controller.PendingUpdateOnExit = _stagedUpdate;
        ApplyOnExitBtn.Visibility = Visibility.Collapsed;
        UpdateStatusText.Text = $"Запланировано: Nebula {_stagedUpdate.Release.TagName} установится автоматически при выходе из программы (текущая игра и Discord не затронуты).";
        _controller.NotifyToast($"Обновление {_stagedUpdate.Release.TagName} применится при закрытии Nebula.");
    }

    private async Task ApplyStagedNowAsync(StagedUpdate staged, bool autoStartBypass, bool autoStartTg)
    {
        _controller.PendingUpdateOnExit = null;
        UpdateStatusText.Text = $"Применяю {staged.Release.TagName} и перезапускаю Nebula (~1 сек)…";

        // Останавливаем движки ТОЛЬКО в последнюю долю секунды перед подменой файлов!
        await _controller.GeoProxy.StopAsync();
        await _controller.TgProxy.StopAsync();
        await _controller.Engine.StopAsync();

        var (ok, msg) = _controller.Updater.LaunchApplyScript(
            staged,
            relaunchAfterApply: true,
            autoStartBypass: autoStartBypass,
            autoStartTg: autoStartTg);

        UpdateStatusText.Text = msg;
        _controller.NotifyToast(msg, !ok);
        if (ok)
        {
            await Task.Delay(150);
            System.Windows.Application.Current.Shutdown(0);
        }
        else
        {
            ApplyNowBtn.IsEnabled = true;
            ApplyOnExitBtn.IsEnabled = true;
        }
    }

    private static string FormatReleaseNotesPreview(string raw)
    {
        // Обрезаем блок SHA-256 внизу, чтобы в окне обновлений сразу были видны изменения
        var idx = raw.IndexOf("### Контрольные суммы", StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
            idx = raw.IndexOf("## Контрольные суммы", StringComparison.OrdinalIgnoreCase);
        var trimmed = idx > 0 ? raw[..idx].Trim() : raw.Trim();
        return trimmed.Replace("\r\n", "\n").Trim();
    }

    private void OnCopyShareCodeClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var code = ProfileShareCodec.Encode(_controller.Settings, _controller.Lists.ReadCustomBypassDomains());
            ShareCodeBox.Text = code;
            System.Windows.Clipboard.SetText(code);
            _controller.NotifyToast("Код профиля NEBULA1 скопирован в буфер обмена.");
        }
        catch (Exception ex)
        {
            _controller.NotifyToast($"Ошибка создания кода: {ex.Message}", isError: true);
        }
    }

    private async void OnApplyShareCodeClick(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = await _controller.ApplySharedProfileAsync(ShareCodeBox.Text);
        if (ok)
            SyncControls();
        _controller.NotifyToast(msg, !ok);
    }

    private void OnSettingToggled(object sender, RoutedEventArgs e)
    {
        if (_suppress)
            return;

        _controller.Settings.EnableSentinelAutoHeal = SentinelToggle.IsChecked == true;
        _controller.Settings.AutoStartBypassOnLaunch = AutoBypassToggle.IsChecked == true;
        _controller.Settings.MinimizeToTrayOnClose = TrayOnCloseToggle.IsChecked == true;
        _controller.Settings.AutoEnableTcpTimestamps = AutoTsToggle.IsChecked == true;
        _controller.Settings.AutoFixRobloxCdn = AutoFixRobloxToggle.IsChecked == true;
        _controller.Settings.StartMinimized = StartMinimizedToggle.IsChecked == true;
        _controller.SaveSettings();
        _controller.NotifyToast("Настройки сохранены.");
    }

    private void OnThemeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppress || !IsLoaded)
            return;

        var theme = ThemeCombo.SelectedIndex == 1 ? NebulaTheme.Graphite : NebulaTheme.Obsidian;
        _controller.Settings.Theme = theme;
        _controller.SaveSettings();
        ThemeManager.Apply(System.Windows.Application.Current.Resources, theme);
        _controller.NotifyToast($"Тема переключена: {theme}");
    }

    private async void OnSavePortsClick(object sender, RoutedEventArgs e)
    {
        var raw = GamePortsBox.Text.Trim();
        if (!StrategyCatalog.IsValidPortRange(raw))
        {
            _controller.NotifyToast("Некорректный диапазон портов. Пример: 1024-65535", isError: true);
            return;
        }

        _controller.Settings.GameFilterTcpPorts = raw;
        _controller.Settings.GameFilterUdpPorts = raw;
        _controller.SaveSettings();
        _controller.NotifyToast($"Игровые порты обновлены: {raw}");
        await _controller.RestartIfRunningAsync();
    }

    private async Task RefreshDefenderStatusAsync()
    {
        bool excluded = await SystemToolsService.IsDefenderExcludedAsync(_controller.Paths.AppRoot);
        DefenderStatusText.Text = excluded
            ? $"Статус исключения Defender: папка {_controller.Paths.AppRoot} уже в исключениях."
            : "Статус исключения Defender: нет (при срабатывании на WinDivert можно добавить только папку Nebula).";
        DefenderBtn.IsEnabled = !excluded;
    }

    private async void OnFixRobloxCdnClick(object sender, RoutedEventArgs e)
    {
        FixRobloxBtn.IsEnabled = false;
        FixRobloxBtn.Content = "Подбираю быстрый Akamai IP…";
        try
        {
            await _controller.RunRobloxCdnFixAsync(forceReprobe: true);
        }
        finally
        {
            FixRobloxBtn.Content = "Починить Roblox CDN (картинки / профили)";
            FixRobloxBtn.IsEnabled = true;
        }
    }

    private async void OnAddDefenderClick(object sender, RoutedEventArgs e)
    {
        DefenderBtn.IsEnabled = false;
        var (ok, msg) = await SystemToolsService.AddDefenderExclusionAsync(_controller.Paths.AppRoot);
        _controller.NotifyToast(msg, !ok);
        await RefreshDefenderStatusAsync();
    }

    private async void OnFlushDnsClick(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = await SystemToolsService.FlushDnsCacheAsync();
        _controller.NotifyToast(msg, !ok);
    }

    private async void OnResetWinDivertClick(object sender, RoutedEventArgs e)
    {
        await _controller.Engine.StopAsync();
        var (ok, msg) = await SystemToolsService.ResetWinDivertServicesAsync();
        _controller.NotifyToast(msg, !ok);
    }

    private void OnOpenFolderClick(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", _controller.Paths.AppRoot) { UseShellExecute = true });
        }
        catch { }
    }

    private void OnExportConfigClick(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Экспорт настроек Nebula",
            Filter = "JSON (*.json)|*.json",
            FileName = "nebula-settings.json"
        };

        if (dlg.ShowDialog() == true)
        {
            File.WriteAllText(dlg.FileName, _controller.Store.Serialize(_controller.Settings));
            _controller.NotifyToast("Настройки экспортированы.");
        }
    }

    private void OnImportConfigClick(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Импорт настроек Nebula",
            Filter = "JSON (*.json)|*.json"
        };

        if (dlg.ShowDialog() == true)
        {
            try
            {
                var imported = _controller.Store.Deserialize(File.ReadAllText(dlg.FileName));
                if (imported is null)
                {
                    _controller.NotifyToast("Файл настроек пуст или повреждён.", isError: true);
                    return;
                }

                _controller.Settings.EnableSentinelAutoHeal = imported.EnableSentinelAutoHeal;
                _controller.Settings.ActiveScenarioId = imported.ActiveScenarioId;
                _controller.Settings.LaunchMode = imported.LaunchMode;
                _controller.Settings.SelectedStrategyId = imported.SelectedStrategyId;
                _controller.Settings.GameFilterMode = imported.GameFilterMode;
                _controller.Settings.GameFilterTcpPorts = imported.GameFilterTcpPorts;
                _controller.Settings.GameFilterUdpPorts = imported.GameFilterUdpPorts;
                _controller.Settings.YoutubeWsMode = imported.YoutubeWsMode;
                _controller.Settings.EnabledServicePacks = imported.EnabledServicePacks;
                _controller.Settings.AutoStartBypassOnLaunch = imported.AutoStartBypassOnLaunch;
                _controller.Settings.MinimizeToTrayOnClose = imported.MinimizeToTrayOnClose;
                _controller.Settings.StartMinimized = imported.StartMinimized;
                _controller.Settings.Theme = imported.Theme;
                _controller.Settings.Orchestrator = imported.Orchestrator;
                _controller.Settings.Tuning = imported.Tuning;
                _controller.Settings.CustomStrategies = imported.CustomStrategies;

                _controller.SaveSettings();
                _controller.ReloadStrategies();
                ThemeManager.Apply(System.Windows.Application.Current.Resources, _controller.Settings.Theme);
                SyncControls();
                _controller.NotifyToast("Настройки успешно импортированы.");
            }
            catch (Exception ex)
            {
                _controller.NotifyToast($"Ошибка импорта: {ex.GetBaseException().Message}", isError: true);
            }
        }
    }
}
