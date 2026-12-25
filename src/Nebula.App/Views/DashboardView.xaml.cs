using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Nebula.Core.Diagnostics;
using Nebula.Core.Engine;
using Nebula.Core.GeoProxy;
using Nebula.Core.Models;
using Nebula.Core.SystemTools;
using Nebula.Core.Telegram;

namespace Nebula.App.Views;

public partial class DashboardView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;
    private readonly Action _openOrchestrator;
    private readonly Action _openStrategies;
    private readonly Action _openDns;
    private readonly Action _openTelegram;
    private readonly Action _openGeo;
    private readonly DispatcherTimer _timer;
    private readonly Dictionary<string, (Ellipse Dot, TextBlock StatusText, TextBlock DetailText)> _serviceCards = new();
    private bool _suppressEvents;
    private bool _probing;

    public DashboardView(
        AppStateController controller,
        Action openOrchestrator,
        Action openStrategies,
        Action openDns,
        Action openTelegram,
        Action openGeo)
    {
        InitializeComponent();
        _controller = controller;
        _openOrchestrator = openOrchestrator;
        _openStrategies = openStrategies;
        _openDns = openDns;
        _openTelegram = openTelegram;
        _openGeo = openGeo;

        BuildQuickCombos();
        BuildScenarioCards();
        BuildServiceCards();
        SyncFromSettings();
        ApplyEngineStatus(_controller.Engine.CurrentStatus);
        ApplyTgProxyStatus(_controller.TgProxy.CurrentStatus);
        ApplyGeoProxyStatus(_controller.GeoProxy.CurrentStatus);

        _controller.Engine.StatusChanged += s => Dispatcher.BeginInvoke(() => ApplyEngineStatus(s));
        _controller.TgProxy.StatusChanged += s => Dispatcher.BeginInvoke(() => ApplyTgProxyStatus(s));
        _controller.GeoProxy.StatusChanged += s => Dispatcher.BeginInvoke(() => ApplyGeoProxyStatus(s));
        _controller.StrategiesChanged += () => Dispatcher.BeginInvoke(SyncFromSettings);
        _controller.SettingsChanged += () => Dispatcher.BeginInvoke(SyncFromSettings);

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) =>
        {
            UpdateUptimeLabel();
            ApplyTgProxyStatus(_controller.TgProxy.CurrentStatus);
            ApplyGeoProxyStatus(_controller.GeoProxy.CurrentStatus);
        };
        _timer.Start();

        Loaded += async (_, _) => await RefreshAutostartToggleAsync();
    }

    private void BuildQuickCombos()
    {
        _suppressEvents = true;

        GameFilterCombo.ItemsSource = new[]
        {
            new ComboOption<GameFilterMode>(GameFilterMode.All, "TCP + UDP (все игры)"),
            new ComboOption<GameFilterMode>(GameFilterMode.Tcp, "Только TCP"),
            new ComboOption<GameFilterMode>(GameFilterMode.Udp, "Только UDP"),
            new ComboOption<GameFilterMode>(GameFilterMode.Disabled, "Отключён")
        };

        YoutubeWsCombo.ItemsSource = new[]
        {
            new ComboOption<YoutubeWsMode>(YoutubeWsMode.WsDisorder, "ws-disorder (рекомендуемый)"),
            new ComboOption<YoutubeWsMode>(YoutubeWsMode.WsDisorder2, "ws-disorder2 (усиленный)"),
            new ComboOption<YoutubeWsMode>(YoutubeWsMode.WsFake, "ws-fake (с подменой)"),
            new ComboOption<YoutubeWsMode>(YoutubeWsMode.Disabled, "Выключен")
        };

        IpSetCombo.ItemsSource = new[]
        {
            new ComboOption<IpSetMode>(IpSetMode.Loaded, "Loaded (список подсетей)"),
            new ComboOption<IpSetMode>(IpSetMode.Any, "Any (все IP)"),
            new ComboOption<IpSetMode>(IpSetMode.None, "None (отключён)")
        };

        _suppressEvents = false;
    }

    private void BuildServiceCards()
    {
        ServiceGrid.Children.Clear();
        _serviceCards.Clear();

        foreach (var (name, host) in NetworkProbeService.QuickMonitorTargets)
        {
            var dot = new Ellipse
            {
                Width = 8,
                Height = 8,
                Fill = (System.Windows.Media.Brush)FindResource("InkMutedBrush"),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 8, 0)
            };

            var nameBlock = new TextBlock
            {
                Text = name,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush"),
                VerticalAlignment = VerticalAlignment.Center
            };

            var header = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal };
            header.Children.Add(dot);
            header.Children.Add(nameBlock);

            var statusText = new TextBlock
            {
                Text = "Не проверялся",
                FontSize = 12,
                Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush"),
                Margin = new Thickness(0, 4, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };

            var hostText = new TextBlock
            {
                Text = host,
                FontSize = 11,
                Foreground = (System.Windows.Media.Brush)FindResource("InkMutedBrush"),
                Margin = new Thickness(0, 2, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };

            var stack = new StackPanel();
            stack.Children.Add(header);
            stack.Children.Add(statusText);
            stack.Children.Add(hostText);

            var card = new Border
            {
                Style = (Style)FindResource("SubCardStyle"),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(4),
                Child = stack
            };

            ServiceGrid.Children.Add(card);
            _serviceCards[name] = (dot, statusText, hostText);
        }
    }

    private void BuildScenarioCards()
    {
        ScenariosGrid.Children.Clear();
        var activeId = _controller.Settings.ActiveScenarioId;

        foreach (var sc in ScenarioProfiles.All)
        {
            bool isSelected = sc.Id.Equals(activeId, StringComparison.OrdinalIgnoreCase);

            var titleRow = new Grid();
            titleRow.Children.Add(new TextBlock
            {
                Text = sc.Name,
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush"),
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            titleRow.Children.Add(new Border
            {
                HorizontalAlignment = System.Windows.HorizontalAlignment.Right,
                Background = (System.Windows.Media.Brush)FindResource("SurfaceBrush"),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(5, 1, 5, 1),
                Child = new TextBlock
                {
                    Text = sc.Tag,
                    FontSize = 10,
                    Foreground = (System.Windows.Media.Brush)FindResource(isSelected ? "ActiveBrush" : "AccentBrush")
                }
            });

            var stack = new StackPanel();
            stack.Children.Add(titleRow);
            stack.Children.Add(new TextBlock
            {
                Text = sc.Description,
                FontSize = 11,
                Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush"),
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 4, 0, 0)
            });

            var card = new Border
            {
                Style = (Style)FindResource("SubCardStyle"),
                Padding = new Thickness(11, 9, 11, 9),
                Margin = new Thickness(4, 0, 4, 0),
                Cursor = System.Windows.Input.Cursors.Hand,
                Background = (System.Windows.Media.Brush)FindResource(isSelected ? "AccentSubtleBrush" : "ElevatedBrush"),
                BorderBrush = (System.Windows.Media.Brush)FindResource(isSelected ? "AccentBrush" : "BorderBrush"),
                Child = stack
            };

            var id = sc.Id;
            card.MouseLeftButtonUp += async (_, _) => await _controller.ApplyScenarioAsync(id);
            ScenariosGrid.Children.Add(card);
        }
    }

    private void SyncFromSettings()
    {
        _suppressEvents = true;

        bool smart = _controller.Settings.LaunchMode == LaunchMode.SmartOrchestrator;

        ModeSmartCard.BorderBrush = (System.Windows.Media.Brush)FindResource(smart ? "AccentBrush" : "BorderBrush");
        ModeSmartCard.Background = (System.Windows.Media.Brush)FindResource(smart ? "AccentSubtleBrush" : "ElevatedBrush");
        ModePresetCard.BorderBrush = (System.Windows.Media.Brush)FindResource(!smart ? "AccentBrush" : "BorderBrush");
        ModePresetCard.Background = (System.Windows.Media.Brush)FindResource(!smart ? "AccentSubtleBrush" : "ElevatedBrush");

        OrchestratorSummaryRow.Visibility = smart ? Visibility.Visible : Visibility.Collapsed;
        PresetPickerRow.Visibility = smart ? Visibility.Collapsed : Visibility.Visible;

        var orch = _controller.Settings.Orchestrator;
        int recipeCount = _controller.Orchestrator.ResolveOrderedRecipes(orch).Count;
        OrchestratorBriefText.Text =
            $"Кольцо Nebula: {recipeCount} рецептов · переключение после {orch.FailsThreshold} сб. / {orch.WindowSeconds}с" +
            (orch.EnableSmartCdnGrouping ? " · CDN-группировка" : "") +
            (orch.SendResetOnSilentDrop ? " · быстрый RST" : "");

        SentinelStatusText.Text = _controller.Settings.EnableSentinelAutoHeal
            ? "Nebula Sentinel: автовосстановление активно"
            : "Nebula Sentinel: выключен (см. Настройки)";
        SentinelStatusText.Foreground = (System.Windows.Media.Brush)FindResource(
            _controller.Settings.EnableSentinelAutoHeal ? "ActiveBrush" : "InkMutedBrush");

        BuildScenarioCards();

        StrategyCombo.ItemsSource = _controller.Strategies;
        StrategyCombo.SelectedItem = _controller.GetSelectedStrategy();

        SelectComboItem(GameFilterCombo, _controller.Settings.GameFilterMode);
        SelectComboItem(YoutubeWsCombo, _controller.Settings.YoutubeWsMode);
        SelectComboItem(IpSetCombo, _controller.Settings.IpSetMode);

        _suppressEvents = false;
    }

    private static void SelectComboItem<T>(System.Windows.Controls.ComboBox combo, T value) where T : struct
    {
        if (combo.ItemsSource is IEnumerable<ComboOption<T>> items)
            combo.SelectedItem = items.FirstOrDefault(i => EqualityComparer<T>.Default.Equals(i.Value, value));
    }

    private async Task RefreshAutostartToggleAsync()
    {
        bool enabled = await SystemToolsService.IsAutostartEnabledAsync();
        _suppressEvents = true;
        AutostartToggle.IsChecked = enabled;
        AutostartSubText.Text = enabled ? "Включён при входе" : "Планировщик задач";
        _suppressEvents = false;
    }

    private void ApplyEngineStatus(EngineStatusSnapshot status)
    {
        var accent = (System.Windows.Media.Color)FindResource("AccentColor");
        var active = (System.Windows.Media.Color)FindResource("ActiveColor");
        var warn = (System.Windows.Media.Color)FindResource("WarnColor");
        var danger = (System.Windows.Media.Color)FindResource("DangerColor");

        switch (status.State)
        {
            case EngineState.Running:
                PowerCoreBtn.Tag = new SolidColorBrush(active);
                CoreOuterRing.Stroke = new SolidColorBrush(active);
                AuraInnerStop.Color = active;
                CoreAura.Opacity = 0.42;
                PowerGlyph.Stroke = new SolidColorBrush(active);
                CoreStateText.Text = "Остановить";
                UpdateUptimeLabel();
                break;

            case EngineState.Starting:
            case EngineState.Stopping:
                PowerCoreBtn.Tag = new SolidColorBrush(warn);
                CoreOuterRing.Stroke = new SolidColorBrush(warn);
                AuraInnerStop.Color = warn;
                CoreAura.Opacity = 0.35;
                PowerGlyph.Stroke = new SolidColorBrush(warn);
                CoreStateText.Text = status.State == EngineState.Starting ? "Запуск…" : "Стоп…";
                CoreSubText.Text = "Nebula Core";
                break;

            case EngineState.Faulted:
                PowerCoreBtn.Tag = new SolidColorBrush(danger);
                CoreOuterRing.Stroke = new SolidColorBrush(danger);
                AuraInnerStop.Color = danger;
                CoreAura.Opacity = 0.32;
                PowerGlyph.Stroke = new SolidColorBrush(danger);
                CoreStateText.Text = "Повторить";
                CoreSubText.Text = "Ошибка";
                break;

            default:
                PowerCoreBtn.Tag = new SolidColorBrush(accent);
                CoreOuterRing.Stroke = (System.Windows.Media.Brush)FindResource("BorderBrush");
                AuraInnerStop.Color = accent;
                CoreAura.Opacity = 0.24;
                PowerGlyph.Stroke = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush");
                CoreStateText.Text = "Запустить";
                CoreSubText.Text = "Остановлен";
                break;
        }
    }

    private void UpdateUptimeLabel()
    {
        var st = _controller.Engine.CurrentStatus;
        if (st.State == EngineState.Running && st.StartedAt is { } started)
        {
            var span = DateTimeOffset.Now - started;
            var m = _controller.Engine.GetPacketMetrics();
            CoreSubText.Text = m.PacketsDesynced > 0
                ? $"{(int)span.TotalHours:00}:{span.Minutes:00}:{span.Seconds:00} · {m.PacketsDesynced} pkt"
                : $"{(int)span.TotalHours:00}:{span.Minutes:00}:{span.Seconds:00}";
        }
    }

    private async void OnPowerCoreClick(object sender, RoutedEventArgs e)
    {
        PowerCoreBtn.IsEnabled = false;
        try { await _controller.ToggleBypassAsync(); }
        finally { PowerCoreBtn.IsEnabled = true; }
    }

    private async void OnSelectSmartMode(object sender, MouseButtonEventArgs e)
    {
        if (_controller.Settings.LaunchMode == LaunchMode.SmartOrchestrator)
            return;

        await _controller.ActivateSmartOrchestratorAsync(startIfStopped: false);
    }

    private async void OnSelectPresetMode(object sender, MouseButtonEventArgs e)
    {
        if (_controller.Settings.LaunchMode == LaunchMode.Preset)
            return;

        await _controller.SelectAndApplyStrategyAsync(_controller.GetSelectedStrategy().Id, startIfStopped: false);
    }

    private async void OnStrategyChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressEvents || StrategyCombo.SelectedItem is not StrategyInfo info)
            return;

        await _controller.SelectAndApplyStrategyAsync(info.Id);
    }

    private async void OnQuickModeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressEvents)
            return;

        if (GameFilterCombo.SelectedItem is ComboOption<GameFilterMode> gf)
            _controller.Settings.GameFilterMode = gf.Value;

        if (YoutubeWsCombo.SelectedItem is ComboOption<YoutubeWsMode> yt)
            _controller.Settings.YoutubeWsMode = yt.Value;

        _controller.SaveSettings();
        await _controller.RestartIfRunningAsync();
    }

    private async void OnIpSetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressEvents || IpSetCombo.SelectedItem is not ComboOption<IpSetMode> opt)
            return;

        var (ok, msg) = _controller.Lists.SetIpSetMode(opt.Value);
        if (ok)
        {
            _controller.Settings.IpSetMode = opt.Value;
            _controller.SaveSettings();
            _controller.NotifyToast(msg);
            await _controller.RestartIfRunningAsync();
        }
        else
        {
            _controller.NotifyToast(msg, isError: true);
            SyncFromSettings();
        }
    }

    private async void OnAutostartToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressEvents)
            return;

        bool target = AutostartToggle.IsChecked == true;
        var exe = Environment.ProcessPath ?? System.IO.Path.Combine(_controller.Paths.AppRoot, "Nebula.exe");
        var (ok, msg) = await SystemToolsService.SetAutostartAsync(target, exe);
        _controller.NotifyToast(msg, !ok);
        await RefreshAutostartToggleAsync();
    }

    private void OnOpenOrchestratorClick(object sender, RoutedEventArgs e) => _openOrchestrator();
    private void OnOpenAutoPickerClick(object sender, RoutedEventArgs e) => _openStrategies();
    private void OnOpenDnsClick(object sender, RoutedEventArgs e) => _openDns();
    private void OnOpenTelegramPageClick(object sender, RoutedEventArgs e) => _openTelegram();
    private void OnOpenGeoPageClick(object sender, RoutedEventArgs e) => _openGeo();
    private void OnOpenTikTokQuickClick(object sender, RoutedEventArgs e) => _controller.OpenTikTokInBrowser();

    private async void OnGeoProxyToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressEvents)
            return;

        GeoProxyToggle.IsEnabled = false;
        try { await _controller.ToggleGeoProxyAsync(); }
        finally { GeoProxyToggle.IsEnabled = true; }
    }

    private void ApplyGeoProxyStatus(GeoProxyStatus st)
    {
        var activeBrush = (System.Windows.Media.Brush)FindResource("ActiveBrush");
        var warnBrush = (System.Windows.Media.Brush)FindResource("WarnBrush");
        var dangerBrush = (System.Windows.Media.Brush)FindResource("DangerBrush");
        var mutedBrush = (System.Windows.Media.Brush)FindResource("InkMutedBrush");
        var secondaryBrush = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush");
        var borderBrush = (System.Windows.Media.Brush)FindResource("BorderBrush");
        var roseBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(244, 63, 94));

        _suppressEvents = true;
        GeoProxyToggle.IsChecked = st.State is GeoProxyState.Running or GeoProxyState.Searching;
        _suppressEvents = false;

        switch (st.State)
        {
            case GeoProxyState.Running:
                GeoSwitchHalo.Stroke = activeBrush;
                GeoSwitchGlyph.Stroke = activeBrush;
                GeoProxyCard.BorderBrush = activeBrush;
                GeoStatusDot.Fill = activeBrush;
                GeoStatusChipText.Text = st.ActiveUpstream is not null
                    ? $"{st.ActiveUpstream.Country} · {st.ActiveUpstream.LatencyMs} мс"
                    : $"Активен · :{st.LocalPort}";
                GeoStatusChipText.Foreground = activeBrush;
                var appsPart = st.SniRouterActive ? $"SNI :443 ({st.PinnedHostsCount} доменов) + PAC" : "PAC (браузеры)";
                GeoProxySubText.Text = $"{appsPart} · Узел: {st.ActiveUpstream?.DisplayAddress ?? "—"} · Пул: {st.HealthyPoolCount} · {TgWsProxyService.FormatBytes(st.BytesTransferred)}";
                break;

            case GeoProxyState.Searching:
                GeoSwitchHalo.Stroke = warnBrush;
                GeoSwitchGlyph.Stroke = warnBrush;
                GeoProxyCard.BorderBrush = borderBrush;
                GeoStatusDot.Fill = warnBrush;
                GeoStatusChipText.Text = "Поиск узла…";
                GeoStatusChipText.Foreground = warnBrush;
                GeoProxySubText.Text = st.StatusText;
                break;

            case GeoProxyState.Faulted:
                GeoSwitchHalo.Stroke = dangerBrush;
                GeoSwitchGlyph.Stroke = dangerBrush;
                GeoProxyCard.BorderBrush = dangerBrush;
                GeoStatusDot.Fill = dangerBrush;
                GeoStatusChipText.Text = "Ошибка";
                GeoStatusChipText.Foreground = dangerBrush;
                GeoProxySubText.Text = st.LastError ?? st.StatusText;
                break;

            default:
                GeoSwitchHalo.Stroke = roseBrush;
                GeoSwitchGlyph.Stroke = roseBrush;
                GeoProxyCard.BorderBrush = borderBrush;
                GeoStatusDot.Fill = mutedBrush;
                GeoStatusChipText.Text = $"Выключен · :{_controller.Settings.GeoProxy.LocalPort}";
                GeoStatusChipText.Foreground = secondaryBrush;
                GeoProxySubText.Text = "Новые видео и рекомендации TikTok прямо в вашем браузере — игры, Discord и YouTube остаются напрямую без VPN";
                break;
        }
    }

    private async void OnAutoFixWizardClick(object sender, RoutedEventArgs e)
    {
        AutoFixBtn.IsEnabled = false;
        try
        {
            var (_, summary) = await _controller.RunAutoFixWizardAsync(step =>
                Dispatcher.Invoke(() =>
                {
                    AutoFixBtn.Content = "Настройка…";
                    ProbeSummaryText.Text = step;
                }));
            ProbeSummaryText.Text = summary;
            OnCheckServicesClick(this, new RoutedEventArgs());
        }
        finally
        {
            AutoFixBtn.Content = "Настроить за 1 клик";
            AutoFixBtn.IsEnabled = true;
        }
    }

    private void OnOpenTgInAppClick(object sender, RoutedEventArgs e) =>
        _controller.OpenTgProxyInTelegram();

    private void OnCopyTgLinkClick(object sender, RoutedEventArgs e)
    {
        try
        {
            System.Windows.Clipboard.SetText(_controller.GetTgProxyLink());
            _controller.NotifyToast("Ссылка tg://proxy скопирована в буфер обмена.");
        }
        catch (Exception ex)
        {
            _controller.NotifyToast($"Ошибка копирования: {ex.Message}", isError: true);
        }
    }

    private async void OnTgProxyToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressEvents)
            return;

        TgProxyToggle.IsEnabled = false;
        try { await _controller.ToggleTgProxyAsync(); }
        finally { TgProxyToggle.IsEnabled = true; }
    }

    private void ApplyTgProxyStatus(TgProxyStatusSnapshot st)
    {
        var activeBrush = (System.Windows.Media.Brush)FindResource("ActiveBrush");
        var warnBrush = (System.Windows.Media.Brush)FindResource("WarnBrush");
        var dangerBrush = (System.Windows.Media.Brush)FindResource("DangerBrush");
        var mutedBrush = (System.Windows.Media.Brush)FindResource("InkMutedBrush");
        var secondaryBrush = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush");
        var borderBrush = (System.Windows.Media.Brush)FindResource("BorderBrush");
        var tgCyan = new SolidColorBrush(System.Windows.Media.Color.FromRgb(56, 189, 248));

        _suppressEvents = true;
        TgProxyToggle.IsChecked = st.State is TgProxyState.Running or TgProxyState.Starting;
        _suppressEvents = false;

        switch (st.State)
        {
            case TgProxyState.Running:
                var host = MtProtoProtocol.ResolveLinkHost(st.ListenHost);
                TgSwitchHalo.Stroke = activeBrush;
                TgSwitchGlyph.Stroke = activeBrush;
                TgProxyCard.BorderBrush = activeBrush;
                TgStatusDot.Fill = activeBrush;
                TgStatusChipText.Text = $"Активен · {host}:{st.ListenPort}";
                TgStatusChipText.Foreground = activeBrush;
                TgProxySubText.Text =
                    $"Соединений: {st.ActiveConnections} (всего {st.TotalConnections}) · ↑{TgWsProxyService.FormatBytes(st.BytesUp)} ↓{TgWsProxyService.FormatBytes(st.BytesDown)} · {st.LastRouteSummary}";
                break;

            case TgProxyState.Starting:
            case TgProxyState.Stopping:
                TgSwitchHalo.Stroke = warnBrush;
                TgSwitchGlyph.Stroke = warnBrush;
                TgProxyCard.BorderBrush = borderBrush;
                TgStatusDot.Fill = warnBrush;
                TgStatusChipText.Text = st.State == TgProxyState.Starting ? "Запуск…" : "Остановка…";
                TgStatusChipText.Foreground = warnBrush;
                break;

            case TgProxyState.Faulted:
                TgSwitchHalo.Stroke = dangerBrush;
                TgSwitchGlyph.Stroke = dangerBrush;
                TgProxyCard.BorderBrush = dangerBrush;
                TgStatusDot.Fill = dangerBrush;
                TgStatusChipText.Text = "Ошибка";
                TgStatusChipText.Foreground = dangerBrush;
                TgProxySubText.Text = st.ErrorMessage ?? "Не удалось запустить Telegram WS Proxy.";
                break;

            default:
                TgSwitchHalo.Stroke = tgCyan;
                TgSwitchGlyph.Stroke = tgCyan;
                TgProxyCard.BorderBrush = borderBrush;
                TgStatusDot.Fill = mutedBrush;
                TgStatusChipText.Text = $"Выключен · :{_controller.Settings.TelegramProxy.Port}";
                TgStatusChipText.Foreground = secondaryBrush;
                TgProxySubText.Text = "Независимый локальный MTProto → WebSocket прокси для Telegram (работает отдельно или вместе с Nebula Core)";
                break;
        }
    }

    private async void OnCheckServicesClick(object sender, RoutedEventArgs e)
    {
        if (_probing)
            return;

        _probing = true;
        CheckServicesBtn.IsEnabled = false;
        ProbeSummaryText.Text = "Выполняю DNS → TCP → TLS → HTTP пробы…";

        foreach (var (_, (dot, status, _)) in _serviceCards)
        {
            dot.Fill = (System.Windows.Media.Brush)FindResource("WarnBrush");
            status.Text = "Проверка…";
            status.Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush");
        }

        try
        {
            var results = await _controller.Probe.ProbeAllQuickTargetsAsync();
            int okCount = 0;

            foreach (var r in results)
            {
                if (r.Success) okCount++;
                if (_serviceCards.TryGetValue(r.Name, out var card))
                {
                    card.Dot.Fill = (System.Windows.Media.Brush)FindResource(r.Success ? "ActiveBrush" : "DangerBrush");
                    card.StatusText.Text = r.Summary;
                    card.StatusText.ToolTip = r.Summary;
                    card.StatusText.Foreground = (System.Windows.Media.Brush)FindResource(r.Success ? "ActiveBrush" : "DangerBrush");
                }
            }

            ProbeSummaryText.Text = $"Доступно {okCount} из {results.Count} сервисов (обновлено в {DateTime.Now:HH:mm:ss})";
        }
        finally
        {
            _probing = false;
            CheckServicesBtn.IsEnabled = true;
        }
    }

    private sealed record ComboOption<T>(T Value, string Label)
    {
        public override string ToString() => Label;
    }
}
