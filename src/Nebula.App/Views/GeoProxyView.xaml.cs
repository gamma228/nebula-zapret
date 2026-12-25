using System.Windows;
using System.Windows.Controls;
using Nebula.Core.GeoProxy;
using Nebula.Core.Telegram;

namespace Nebula.App.Views;

public partial class GeoProxyView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;
    private readonly Dictionary<string, System.Windows.Controls.CheckBox> _packToggles = new(StringComparer.OrdinalIgnoreCase);

    public GeoProxyView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;

        BuildPackControls();
        SyncFromSettings();
        ApplyStatus(_controller.GeoProxy.CurrentStatus);
        RenderNodesPool(_controller.GeoProxy.GetPoolSnapshot());

        _controller.GeoProxy.StatusChanged += s => Dispatcher.BeginInvoke(() => ApplyStatus(s));
        _controller.GeoProxy.PoolUpdated += pool => Dispatcher.BeginInvoke(() => RenderNodesPool(pool));
    }

    private void BuildPackControls()
    {
        GeoPacksPanel.Children.Clear();
        _packToggles.Clear();

        foreach (var pack in GeoServicePacks.All)
        {
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var textStack = new StackPanel { Margin = new Thickness(0, 0, 12, 0) };
            textStack.Children.Add(new TextBlock
            {
                Text = $"{pack.Name} ({pack.Domains.Count})",
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush")
            });
            textStack.Children.Add(new TextBlock
            {
                Text = pack.Description,
                FontSize = 11.5,
                Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush"),
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 2, 0, 0)
            });

            var toggle = new System.Windows.Controls.CheckBox
            {
                Style = (Style)FindResource("NebulaToggle"),
                VerticalAlignment = VerticalAlignment.Center
            };
            _packToggles[pack.Id] = toggle;

            Grid.SetColumn(textStack, 0);
            Grid.SetColumn(toggle, 1);
            grid.Children.Add(textStack);
            grid.Children.Add(toggle);

            GeoPacksPanel.Children.Add(new Border
            {
                Style = (Style)FindResource("SubCardStyle"),
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(0, 0, 0, 8),
                Child = grid
            });
        }
    }

    private void SyncFromSettings()
    {
        var g = _controller.Settings.GeoProxy;
        g.EnsureValidDefaults();

        foreach (var (id, cb) in _packToggles)
            cb.IsChecked = g.EnabledGeoPacks.Contains(id, StringComparer.OrdinalIgnoreCase);

        DesktopSniToggle.IsChecked = g.EnableDesktopAppSniRouter;
        AutoPacToggle.IsChecked = g.AutoConfigureSystemPac;
        AutoHuntToggle.IsChecked = g.EnableAutoFreeProxyHunt;
        TurboCdnToggle.IsChecked = g.TikTokTurboDirectVideo;
        AutoStartGeoToggle.IsChecked = g.AutoStartWithApp;
        PortBox.Text = g.LocalPort.ToString();
        CustomDomainsBox.Text = g.CustomDomains;
        CustomUpstreamsBox.Text = g.CustomUpstreams;
    }

    private void SaveControlsToSettings()
    {
        var g = _controller.Settings.GeoProxy;
        g.EnabledGeoPacks = _packToggles.Where(kv => kv.Value.IsChecked == true).Select(kv => kv.Key).ToList();
        g.EnableDesktopAppSniRouter = DesktopSniToggle.IsChecked == true;
        g.AutoConfigureSystemPac = AutoPacToggle.IsChecked == true;
        g.EnableAutoFreeProxyHunt = AutoHuntToggle.IsChecked == true;
        g.TikTokTurboDirectVideo = TurboCdnToggle.IsChecked == true;
        g.AutoStartWithApp = AutoStartGeoToggle.IsChecked == true;
        g.CustomDomains = CustomDomainsBox.Text.Trim();
        g.CustomUpstreams = CustomUpstreamsBox.Text.Trim();
        if (int.TryParse(PortBox.Text.Trim(), out int port) && port is >= 1024 and <= 65535)
            g.LocalPort = port;
        else
            PortBox.Text = g.LocalPort.ToString();

        _controller.SaveSettings();
    }

    private void ApplyStatus(GeoProxyStatus st)
    {
        var activeBrush = (System.Windows.Media.Brush)FindResource("ActiveBrush");
        var warnBrush = (System.Windows.Media.Brush)FindResource("WarnBrush");
        var dangerBrush = (System.Windows.Media.Brush)FindResource("DangerBrush");
        var mutedBrush = (System.Windows.Media.Brush)FindResource("InkMutedBrush");
        var borderBrush = (System.Windows.Media.Brush)FindResource("BorderBrush");

        switch (st.State)
        {
            case GeoProxyState.Running:
                StatusDot.Fill = activeBrush;
                StatusCard.BorderBrush = activeBrush;
                StatusTitleText.Text = "AI Unlocker и Гео-обход активен";
                StatusDetailText.Text = st.ActiveUpstream is not null
                    ? $"Трафик выбранных нейросетей и сайтов идёт через {st.ActiveUpstream.DisplayLabel}. Игры, Discord, YouTube и банки работают напрямую."
                    : st.StatusText;
                ToggleGeoBtn.Content = "Выключить AI / Гео-обход";
                break;

            case GeoProxyState.Searching:
                StatusDot.Fill = warnBrush;
                StatusCard.BorderBrush = warnBrush;
                StatusTitleText.Text = "Поиск быстрого зарубежного узла…";
                StatusDetailText.Text = st.StatusText;
                ToggleGeoBtn.Content = "Поиск…";
                break;

            case GeoProxyState.Faulted:
                StatusDot.Fill = dangerBrush;
                StatusCard.BorderBrush = dangerBrush;
                StatusTitleText.Text = "Ошибка запуска";
                StatusDetailText.Text = st.LastError ?? st.StatusText;
                ToggleGeoBtn.Content = "Повторить запуск";
                break;

            default:
                StatusDot.Fill = mutedBrush;
                StatusCard.BorderBrush = borderBrush;
                StatusTitleText.Text = "Остановлен";
                StatusDetailText.Text = "Нажмите «Включить AI / Гео-обход»: Nebula найдёт быстрый зарубежный узел, поднимет прозрачный SNI-роутер (127.0.0.2:443) для приложений/IDE и PAC для браузеров.";
                ToggleGeoBtn.Content = "Включить AI / Гео-обход";
                break;
        }

        var sniLabel = st.SniRouterActive ? $"вкл ({st.PinnedHostsCount} доменов)" : "выкл";
        var pacLabel = st.PacActive ? $"вкл (:{st.LocalPort})" : "выкл";
        MetricsText.Text = $"Приложения/IDE (SNI :443): {sniLabel} · Браузеры (PAC): {pacLabel} · Узлов: {st.HealthyPoolCount} · Запросов: {st.TotalRequests} · {TgWsProxyService.FormatBytes(st.BytesTransferred)}";
        RenderNodesPool(_controller.GeoProxy.GetPoolSnapshot());
    }

    private void RenderNodesPool(IReadOnlyList<GeoProxyEndpoint> pool)
    {
        NodesPoolPanel.Children.Clear();
        PoolEmptyHint.Visibility = pool.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        var activeKey = _controller.GeoProxy.CurrentStatus.ActiveUpstream?.Key;

        foreach (var node in pool.Take(10))
        {
            bool isActive = string.Equals(node.Key, activeKey, StringComparison.OrdinalIgnoreCase);

            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var labelStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            labelStack.Children.Add(new TextBlock
            {
                Text = isActive ? $"● {node.DisplayLabel}" : node.DisplayLabel,
                FontFamily = (System.Windows.Media.FontFamily)FindResource("MonoFont"),
                FontSize = 11.5,
                FontWeight = isActive ? FontWeights.SemiBold : FontWeights.Normal,
                Foreground = (System.Windows.Media.Brush)FindResource(isActive ? "ActiveBrush" : (node.IsAlive ? "InkPrimaryBrush" : "InkMutedBrush")),
                TextTrimming = TextTrimming.CharacterEllipsis
            });

            var pickBtn = new System.Windows.Controls.Button
            {
                Content = isActive ? "Активен" : "Выбрать",
                Style = (Style)FindResource("SecondaryButton"),
                Padding = new Thickness(9, 3, 9, 3),
                IsEnabled = !isActive
            };
            var key = node.Key;
            pickBtn.Click += (_, _) =>
            {
                if (_controller.GeoProxy.SelectUpstream(key))
                    _controller.NotifyToast($"Активный узел переключён: {node.DisplayLabel}");
            };

            Grid.SetColumn(labelStack, 0);
            Grid.SetColumn(pickBtn, 1);
            row.Children.Add(labelStack);
            row.Children.Add(pickBtn);

            NodesPoolPanel.Children.Add(new Border
            {
                Style = (Style)FindResource("SubCardStyle"),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0, 0, 0, 6),
                BorderBrush = (System.Windows.Media.Brush)FindResource(isActive ? "ActiveBrush" : "BorderBrush"),
                Child = row
            });
        }
    }

    private async void OnToggleGeoClick(object sender, RoutedEventArgs e)
    {
        SaveControlsToSettings();
        ToggleGeoBtn.IsEnabled = false;
        try { await _controller.ToggleGeoProxyAsync(); }
        finally { ToggleGeoBtn.IsEnabled = true; }
    }

    private async void OnHuntNodesClick(object sender, RoutedEventArgs e)
    {
        SaveControlsToSettings();
        HuntBtn.IsEnabled = false;
        HuntBtn.Content = "Ищу узлы…";
        try
        {
            var (ok, _, msg) = await _controller.GeoProxy.RescanNodesAsync(
                _controller.Settings.GeoProxy,
                step => Dispatcher.BeginInvoke(() => StatusDetailText.Text = step));
            _controller.NotifyToast(msg, !ok);
        }
        finally
        {
            HuntBtn.Content = "Найти быстрые узлы";
            HuntBtn.IsEnabled = true;
        }
    }

    private async void OnSaveAndApplyClick(object sender, RoutedEventArgs e)
    {
        SaveControlsToSettings();
        if (_controller.GeoProxy.CurrentStatus.State == GeoProxyState.Running)
            await _controller.RestartGeoProxyIfRunningAsync();
        else
            _controller.NotifyToast("Настройки TikTok / Гео-обхода сохранены.");
    }

    private void OnPresetAllClick(object sender, RoutedEventArgs e) => ApplyPackPreset(GeoServicePacks.AllAiAndTikTokPackIds, true, "Выбран набор: Все нейросети + TikTok.");
    private void OnPresetAiOnlyClick(object sender, RoutedEventArgs e) => ApplyPackPreset(GeoServicePacks.AllAiPackIds, true, "Выбран набор: Только нейросети (AI Unlocker).");
    private void OnPresetSoftGamesClick(object sender, RoutedEventArgs e) => ApplyPackPreset(GeoServicePacks.AllSoftwareAndGamesPackIds, true, "Выбран набор: Софт, драйверы, дизайн и игры.");
    private void OnPresetMaxAllClick(object sender, RoutedEventArgs e) => ApplyPackPreset(GeoServicePacks.AllPackIds, true, "Выбран максимальный набор: все 13 пакетов (AI, TikTok, Софт, Игры, Дизайн, Медиа).");
    private void OnPresetTikTokOnlyClick(object sender, RoutedEventArgs e) => ApplyPackPreset(["tiktok"], false, "Выбран набор: Только TikTok.");

    private void ApplyPackPreset(IReadOnlyList<string> packIds, bool enableSniRouter, string toast)
    {
        var g = _controller.Settings.GeoProxy;
        g.EnabledGeoPacks = [.. packIds];
        g.EnableDesktopAppSniRouter = enableSniRouter;
        _controller.SaveSettings();
        SyncFromSettings();
        _controller.NotifyToast(toast);
    }

    private void OnOpenTikTokClick(object sender, RoutedEventArgs e) => _controller.OpenTikTokInBrowser();
    private void OnOpenIncognitoClick(object sender, RoutedEventArgs e) => _controller.OpenTikTokIncognito();

    private void OnCopyPacUrlClick(object sender, RoutedEventArgs e)
    {
        var url = _controller.GeoProxy.GetPacUrl(_controller.Settings.GeoProxy.LocalPort);
        System.Windows.Clipboard.SetText(url);
        _controller.NotifyToast($"PAC URL скопирован: {url}");
    }
}
