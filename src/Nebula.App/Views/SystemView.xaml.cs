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
    private bool _suppress;

    public SystemView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;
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
        StartMinimizedToggle.IsChecked = _controller.Settings.StartMinimized;
        ThemeCombo.SelectedIndex = _controller.Settings.Theme == NebulaTheme.Graphite ? 1 : 0;
        GamePortsBox.Text = _controller.Settings.GameFilterTcpPorts;
        _suppress = false;
    }

    private void OnSettingToggled(object sender, RoutedEventArgs e)
    {
        if (_suppress)
            return;

        _controller.Settings.EnableSentinelAutoHeal = SentinelToggle.IsChecked == true;
        _controller.Settings.AutoStartBypassOnLaunch = AutoBypassToggle.IsChecked == true;
        _controller.Settings.MinimizeToTrayOnClose = TrayOnCloseToggle.IsChecked == true;
        _controller.Settings.AutoEnableTcpTimestamps = AutoTsToggle.IsChecked == true;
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

    private async void OnAddDefenderClick(object sender, RoutedEventArgs e)
    {
        DefenderBtn.IsEnabled = false;
        var (ok, msg) = await SystemToolsService.AddDefenderExclusionAsync(_controller.Paths.AppRoot);
        _controller.NotifyToast(msg, !ok);
        await RefreshDefenderStatusAsync();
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
