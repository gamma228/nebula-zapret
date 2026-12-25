using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Nebula.App.Views;
using Nebula.Core.Engine;
using Nebula.Core.GeoProxy;
using Nebula.Core.Models;
using Nebula.Core.SystemTools;
using Nebula.Core.Telegram;
using WinForms = System.Windows.Forms;

namespace Nebula.App;

public partial class MainWindow : Window
{
    private readonly AppStateController _controller;
    private readonly bool _autoStartBypass;
    private readonly bool _autoStartTg;
    private readonly string? _screenshotPath;
    private readonly DispatcherTimer _uptimeTimer;
    private readonly DispatcherTimer _toastTimer;

    private readonly DashboardView _dashboardView;
    private readonly OrchestratorView _orchestratorView;
    private readonly StrategiesView _strategiesView;
    private readonly ListsView _listsView;
    private readonly TelegramProxyView _telegramView;
    private readonly GeoProxyView _geoProxyView;
    private readonly DnsView _dnsView;
    private readonly NetworkView _networkView;
    private readonly LogsView _logsView;
    private readonly SystemView _systemView;

    private WinForms.NotifyIcon? _trayIcon;
    private bool _exiting;

    public MainWindow(
        NebulaPaths paths,
        SettingsStore store,
        NebulaSettings settings,
        bool autoStartBypass,
        bool autoStartTg,
        bool startMinimized,
        string? screenshotPath,
        string? initialPage = null)
    {
        InitializeComponent();

        _controller = new AppStateController(paths, store, settings);
        _autoStartBypass = autoStartBypass || settings.AutoStartBypassOnLaunch;
        _autoStartTg = autoStartTg || settings.TelegramProxy.AutoStartWithApp;
        _screenshotPath = screenshotPath;

        _dashboardView = new DashboardView(_controller, NavigateToOrchestrator, NavigateToStrategies, NavigateToDns, NavigateToTelegram, NavigateToGeo);
        _orchestratorView = new OrchestratorView(_controller);
        _strategiesView = new StrategiesView(_controller);
        _listsView = new ListsView(_controller);
        _telegramView = new TelegramProxyView(_controller);
        _geoProxyView = new GeoProxyView(_controller);
        _dnsView = new DnsView(_controller);
        _networkView = new NetworkView(_controller);
        _logsView = new LogsView(_controller);
        _systemView = new SystemView(_controller);

        PageHost.Content = _dashboardView;

        _controller.Engine.StatusChanged += OnEngineStatusChanged;
        _controller.TgProxy.StatusChanged += OnTgProxyStatusChanged;
        _controller.GeoProxy.StatusChanged += OnGeoProxyStatusChanged;
        _controller.SettingsChanged += UpdateRailSummary;
        _controller.ToastRequested += OnToastRequested;

        _uptimeTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _uptimeTimer.Tick += (_, _) => UpdateUptime();
        _uptimeTimer.Start();

        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer.Stop();
            ToastBanner.Visibility = Visibility.Collapsed;
        };

        if (!SystemToolsService.IsAdministrator())
            AdminBanner.Visibility = Visibility.Visible;

        if (string.IsNullOrEmpty(_screenshotPath))
            InitializeTrayIcon();

        UpdateRailSummary();
        RailVersionText.Text = $"v{UpdateService.GetCurrentVersionString()}";
        ApplyEngineStatus(_controller.Engine.CurrentStatus);
        ApplyTgProxyStatus(_controller.TgProxy.CurrentStatus);
        ApplyGeoProxyStatus(_controller.GeoProxy.CurrentStatus);

        if (!string.IsNullOrWhiteSpace(initialPage))
            SelectPageByName(initialPage);

        SourceInitialized += OnSourceInitialized;
        Loaded += OnWindowLoaded;
        Microsoft.Win32.SystemEvents.PowerModeChanged += OnPowerModeChanged;

        if (startMinimized && string.IsNullOrEmpty(_screenshotPath))
            Hide();
    }

    private void SelectPageByName(string page)
    {
        switch (page.Trim().ToLowerInvariant())
        {
            case "orchestrator": NavOrchestrator.IsChecked = true; break;
            case "strategies":
            case "presets": NavStrategies.IsChecked = true; break;
            case "lists": NavLists.IsChecked = true; break;
            case "telegram":
            case "tg": NavTelegram.IsChecked = true; break;
            case "tiktok":
            case "geo": NavGeo.IsChecked = true; break;
            case "dns": NavDns.IsChecked = true; break;
            case "diagnostics":
            case "network": NavNetwork.IsChecked = true; break;
            case "logs": NavLogs.IsChecked = true; break;
            case "system": NavSystem.IsChecked = true; break;
            default: NavDashboard.IsChecked = true; break;
        }
    }

    private void OnSourceInitialized(object? sender, EventArgs e)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        int dark = 1;
        DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int));
        int cornerPref = 2;
        DwmSetWindowAttribute(hwnd, 33, ref cornerPref, sizeof(int));
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        _controller.Engine.Log(LogLevel.Info, "Nebula",
            $"Nebula v{UpdateService.GetCurrentVersionString()} готова. Пресетов: {_controller.Strategies.Count} · Умный оркестратор · Telegram WS Proxy · Радар доменов · Автообновление.");

        if (!string.IsNullOrEmpty(_screenshotPath))
        {
            await Task.Delay(350);
            CaptureWindowScreenshot(_screenshotPath);
            _exiting = true;
            System.Windows.Application.Current.Shutdown(0);
            return;
        }

        if (_autoStartBypass && SystemToolsService.IsAdministrator())
            await _controller.StartActiveModeAsync();

        if (_autoStartTg)
            await _controller.StartTgProxyAsync();

        if (_controller.Settings.GeoProxy.AutoStartWithApp)
            await _controller.StartGeoProxyAsync();

        // Фоновая тихая проверка обновлений на GitHub
        _ = Task.Run(async () =>
        {
            var (ok, rel, _) = await _controller.Updater.CheckForUpdateAsync();
            if (ok && rel is { IsNewerThanCurrent: true })
                _controller.NotifyToast($"Доступна новая версия Nebula {rel.TagName} — обновите в разделе Настройки.");
        });
    }

    private void CaptureWindowScreenshot(string outputPath)
    {
        UpdateLayout();
        var dpi = VisualTreeHelper.GetDpi(this);
        int width = Math.Max(1, (int)Math.Round(ActualWidth * dpi.DpiScaleX));
        int height = Math.Max(1, (int)Math.Round(ActualHeight * dpi.DpiScaleY));

        var rtb = new RenderTargetBitmap(width, height, dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        rtb.Render(this);

        var dir = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(rtb));
        using var fs = File.Create(outputPath);
        encoder.Save(fs);
    }

    private void InitializeTrayIcon()
    {
        _trayIcon = new WinForms.NotifyIcon
        {
            Text = "Nebula — обход DPI",
            Icon = TrayIconHelper.CreateIcon(EngineState.Stopped),
            Visible = true
        };

        _trayIcon.DoubleClick += (_, _) => Dispatcher.Invoke(RestoreFromTray);
        RebuildTrayMenu();
    }

    private void RebuildTrayMenu()
    {
        if (_trayIcon is null)
            return;

        var menu = new WinForms.ContextMenuStrip();
        var running = _controller.Engine.CurrentStatus.State == EngineState.Running;
        var tgRunning = _controller.TgProxy.CurrentStatus.State == TgProxyState.Running;
        var geoRunning = _controller.GeoProxy.CurrentStatus.State is GeoProxyState.Running or GeoProxyState.Searching;

        menu.Items.Add("Открыть Nebula", null, (_, _) => Dispatcher.Invoke(RestoreFromTray));
        menu.Items.Add(running ? "Остановить обход DPI" : "Запустить обход DPI", null, async (_, _) =>
        {
            await Dispatcher.InvokeAsync(async () => await _controller.ToggleBypassAsync());
        });
        menu.Items.Add(tgRunning ? "Выключить Telegram WS Proxy" : "Включить Telegram WS Proxy", null, async (_, _) =>
        {
            await Dispatcher.InvokeAsync(async () => await _controller.ToggleTgProxyAsync());
        });
        menu.Items.Add(geoRunning ? "Выключить TikTok / Гео-обход" : "Включить TikTok / Гео-обход", null, async (_, _) =>
        {
            await Dispatcher.InvokeAsync(async () => await _controller.ToggleGeoProxyAsync());
        });
        menu.Items.Add("Открыть прокси в Telegram", null, (_, _) => Dispatcher.Invoke(() => _controller.OpenTgProxyInTelegram()));
        menu.Items.Add(new WinForms.ToolStripSeparator());

        var orchItem = new WinForms.ToolStripMenuItem("Умный оркестратор Nebula")
        {
            Checked = _controller.Settings.LaunchMode == LaunchMode.SmartOrchestrator
        };
        orchItem.Click += async (_, _) => await Dispatcher.InvokeAsync(async () => await _controller.ActivateSmartOrchestratorAsync(startIfStopped: running));
        menu.Items.Add(orchItem);

        var stratMenu = new WinForms.ToolStripMenuItem("Пресеты");
        foreach (var s in _controller.Strategies.Take(10))
        {
            var item = new WinForms.ToolStripMenuItem(s.Name)
            {
                Checked = _controller.Settings.LaunchMode == LaunchMode.Preset
                    && s.Id.Equals(_controller.Settings.SelectedStrategyId, StringComparison.OrdinalIgnoreCase)
            };
            var id = s.Id;
            item.Click += async (_, _) => await Dispatcher.InvokeAsync(async () => await _controller.SelectAndApplyStrategyAsync(id));
            stratMenu.DropDownItems.Add(item);
        }

        menu.Items.Add(stratMenu);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add("Выход", null, async (_, _) => await Dispatcher.InvokeAsync(ExitApplicationAsync));

        _trayIcon.ContextMenuStrip?.Dispose();
        _trayIcon.ContextMenuStrip = menu;
    }

    private void RestoreFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        Activate();
    }

    private void OnPowerModeChanged(object sender, Microsoft.Win32.PowerModeChangedEventArgs e)
    {
        if (e.Mode == Microsoft.Win32.PowerModes.Resume)
            _controller.Sentinel.NotifySystemResume();
    }

    private async Task ExitApplicationAsync()
    {
        _exiting = true;
        Microsoft.Win32.SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        await _controller.GeoProxy.StopAsync();
        await _controller.TgProxy.StopAsync();
        await _controller.Engine.StopAsync();
        ApplyPendingUpdateOnExitIfAny();
        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }

        _controller.Dispose();
        System.Windows.Application.Current.Shutdown(0);
    }

    private void ApplyPendingUpdateOnExitIfAny()
    {
        var pending = _controller.PendingUpdateOnExit;
        if (pending is null)
            return;

        _controller.PendingUpdateOnExit = null;
        _controller.Updater.LaunchApplyScript(pending, relaunchAfterApply: false, autoStartBypass: false, autoStartTg: false);
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_exiting && _controller.Settings.MinimizeToTrayOnClose && _trayIcon is not null)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        if (!_exiting)
        {
            _exiting = true;
            ApplyPendingUpdateOnExitIfAny();
            _controller.Dispose();
            if (_trayIcon is not null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
                _trayIcon = null;
            }

            System.Windows.Application.Current.Shutdown(0);
        }

        base.OnClosing(e);
    }

    private void OnNavChecked(object sender, RoutedEventArgs e)
    {
        if (PageHost is null)
            return;

        if (sender == NavDashboard) PageHost.Content = _dashboardView;
        else if (sender == NavOrchestrator) PageHost.Content = _orchestratorView;
        else if (sender == NavStrategies) PageHost.Content = _strategiesView;
        else if (sender == NavLists) PageHost.Content = _listsView;
        else if (sender == NavTelegram) PageHost.Content = _telegramView;
        else if (sender == NavGeo) PageHost.Content = _geoProxyView;
        else if (sender == NavDns) PageHost.Content = _dnsView;
        else if (sender == NavNetwork) PageHost.Content = _networkView;
        else if (sender == NavLogs) PageHost.Content = _logsView;
        else if (sender == NavSystem) PageHost.Content = _systemView;
    }

    private void NavigateToOrchestrator() => NavOrchestrator.IsChecked = true;
    private void NavigateToStrategies() => NavStrategies.IsChecked = true;
    private void NavigateToDns() => NavDns.IsChecked = true;
    private void NavigateToTelegram() => NavTelegram.IsChecked = true;
    private void NavigateToGeo() => NavGeo.IsChecked = true;
    private void OnTgStatusPillClick(object sender, System.Windows.Input.MouseButtonEventArgs e) => NavigateToTelegram();
    private void OnGeoStatusPillClick(object sender, System.Windows.Input.MouseButtonEventArgs e) => NavigateToGeo();

    private void OnGeoProxyStatusChanged(GeoProxyStatus status) =>
        Dispatcher.BeginInvoke(() => ApplyGeoProxyStatus(status));

    private void ApplyGeoProxyStatus(GeoProxyStatus status)
    {
        var (text, brushKey) = status.State switch
        {
            GeoProxyState.Running => ($"AI / TikTok: {status.ActiveUpstream?.Country ?? "ON"}", "ActiveBrush"),
            GeoProxyState.Searching => ("AI / TikTok: Поиск…", "WarnBrush"),
            GeoProxyState.Faulted => ("AI / TikTok: Ошибка", "DangerBrush"),
            _ => ("AI / TikTok: Выкл", "InkMutedBrush")
        };

        GeoTitleStatusText.Text = text;
        var brush = (System.Windows.Media.Brush)FindResource(brushKey);
        GeoTitleStatusDot.Fill = brush;
        GeoTitleStatusText.Foreground = status.State == GeoProxyState.Running
            ? brush
            : (System.Windows.Media.Brush)FindResource("InkSecondaryBrush");
        RebuildTrayMenu();
    }

    private void OnTgProxyStatusChanged(TgProxyStatusSnapshot status) =>
        Dispatcher.BeginInvoke(() => ApplyTgProxyStatus(status));

    private void ApplyTgProxyStatus(TgProxyStatusSnapshot status)
    {
        var (text, brushKey) = status.State switch
        {
            TgProxyState.Running => ($"TG Proxy: :{status.ListenPort}", "ActiveBrush"),
            TgProxyState.Starting => ("TG Proxy: Запуск…", "WarnBrush"),
            TgProxyState.Stopping => ("TG Proxy: Стоп…", "WarnBrush"),
            TgProxyState.Faulted => ("TG Proxy: Ошибка", "DangerBrush"),
            _ => ("TG Proxy: Выкл", "InkMutedBrush")
        };

        TgTitleStatusText.Text = text;
        var brush = (System.Windows.Media.Brush)FindResource(brushKey);
        TgTitleStatusDot.Fill = brush;
        TgTitleStatusText.Foreground = status.State == TgProxyState.Running
            ? brush
            : (System.Windows.Media.Brush)FindResource("InkSecondaryBrush");

        if (_trayIcon is not null)
            RebuildTrayMenu();
    }

    private void OnEngineStatusChanged(EngineStatusSnapshot status) =>
        Dispatcher.BeginInvoke(() => ApplyEngineStatus(status));

    private void ApplyEngineStatus(EngineStatusSnapshot status)
    {
        var (text, brushKey) = status.State switch
        {
            EngineState.Running => ("DPI: Активен", "ActiveBrush"),
            EngineState.Starting => ("DPI: Запуск…", "WarnBrush"),
            EngineState.Stopping => ("DPI: Остановка…", "WarnBrush"),
            EngineState.Faulted => ("DPI: Ошибка", "DangerBrush"),
            _ => ("DPI: Остановлен", "InkMutedBrush")
        };

        TitleStatusText.Text = text;
        var brush = (System.Windows.Media.Brush)FindResource(brushKey);
        TitleStatusDot.Fill = brush;
        TitleStatusText.Foreground = status.State == EngineState.Running
            ? brush
            : (System.Windows.Media.Brush)FindResource("InkSecondaryBrush");

        if (_trayIcon is not null)
        {
            var old = _trayIcon.Icon;
            _trayIcon.Icon = TrayIconHelper.CreateIcon(status.State);
            old?.Dispose();
            _trayIcon.Text = status.State == EngineState.Running
                ? $"Nebula — активен ({_controller.GetActiveModeDisplayName()})"
                : "Nebula — остановлен";
            RebuildTrayMenu();
        }

        UpdateUptime();
    }

    private void UpdateRailSummary()
    {
        Dispatcher.Invoke(() =>
        {
            RailModeLabel.Text = _controller.Settings.LaunchMode == LaunchMode.SmartOrchestrator
                ? "Умный оркестратор"
                : "Выбранный пресет";
            RailStrategyName.Text = _controller.GetActiveModeDisplayName();
            RebuildTrayMenu();
        });
    }

    private void UpdateUptime()
    {
        var st = _controller.Engine.CurrentStatus;
        if (st.State == EngineState.Running && st.StartedAt is { } started)
        {
            var span = DateTimeOffset.Now - started;
            RailUptimeText.Text = $"{(int)span.TotalHours:00}:{span.Minutes:00}:{span.Seconds:00}";
        }
        else
        {
            RailUptimeText.Text = "00:00:00";
        }
    }

    private void OnToastRequested(string message, bool isError)
    {
        Dispatcher.BeginInvoke(() =>
        {
            ToastText.Text = message;
            ToastDot.Fill = (System.Windows.Media.Brush)FindResource(isError ? "DangerBrush" : "ActiveBrush");
            ToastBanner.Visibility = Visibility.Visible;
            _toastTimer.Stop();
            _toastTimer.Start();
        });
    }

    private void OnElevateClick(object sender, RoutedEventArgs e)
    {
        if (SystemToolsService.TryRelaunchElevated())
        {
            _exiting = true;
            System.Windows.Application.Current.Shutdown(0);
        }
        else
        {
            _controller.NotifyToast("Запрос прав администратора отменён.", isError: true);
        }
    }

    private void OnMinimizeClick(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void OnMaximizeClick(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
