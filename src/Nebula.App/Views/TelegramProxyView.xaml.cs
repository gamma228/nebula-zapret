using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Nebula.Core.Models;
using Nebula.Core.SystemTools;
using Nebula.Core.Telegram;

namespace Nebula.App.Views;

public partial class TelegramProxyView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;
    private readonly DispatcherTimer _timer;
    private readonly Dictionary<int, (Ellipse Dot, TextBlock BestText, TextBlock DetailText)> _dcCards = new();
    private string _lastQrLink = string.Empty;
    private bool _probingDcs;

    public TelegramProxyView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;

        BuildDcRadarCards();
        SyncSettingsToUi();
        ApplyStatus(_controller.TgProxy.CurrentStatus);

        _controller.TgProxy.StatusChanged += s => Dispatcher.BeginInvoke(() => ApplyStatus(s));
        _controller.SettingsChanged += () => Dispatcher.BeginInvoke(SyncSettingsToUi);

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => ApplyStatus(_controller.TgProxy.CurrentStatus);
        _timer.Start();
    }

    private void BuildDcRadarCards()
    {
        DcRadarGrid.Children.Clear();
        _dcCards.Clear();

        foreach (int dc in new[] { 1, 2, 3, 4, 5 })
        {
            var dot = new Ellipse
            {
                Width = 8,
                Height = 8,
                Fill = (System.Windows.Media.Brush)FindResource("InkMutedBrush"),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 7, 0)
            };

            var header = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal };
            header.Children.Add(dot);
            header.Children.Add(new TextBlock
            {
                Text = $"DC{dc}",
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush")
            });

            var location = MtProtoProtocol.DcLocations[dc].Replace($"DC{dc} · ", "");
            var locText = new TextBlock
            {
                Text = location,
                FontSize = 11,
                Foreground = (System.Windows.Media.Brush)FindResource("InkMutedBrush"),
                Margin = new Thickness(0, 2, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };

            var bestText = new TextBlock
            {
                Text = "Не проверялся",
                FontSize = 11.5,
                FontWeight = FontWeights.Medium,
                Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush"),
                Margin = new Thickness(0, 6, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };

            var detailText = new TextBlock
            {
                Text = MtProtoProtocol.DcDefaultIps[dc],
                FontFamily = (System.Windows.Media.FontFamily)FindResource("MonoFont"),
                FontSize = 10.5,
                Foreground = (System.Windows.Media.Brush)FindResource("InkMutedBrush"),
                Margin = new Thickness(0, 2, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };

            var stack = new StackPanel();
            stack.Children.Add(header);
            stack.Children.Add(locText);
            stack.Children.Add(bestText);
            stack.Children.Add(detailText);

            var card = new Border
            {
                Style = (Style)FindResource("SubCardStyle"),
                Padding = new Thickness(11, 9, 11, 9),
                Margin = new Thickness(4, 0, 4, 0),
                Child = stack
            };

            DcRadarGrid.Children.Add(card);
            _dcCards[dc] = (dot, bestText, detailText);
        }
    }

    private void SyncSettingsToUi()
    {
        var cfg = _controller.Settings.TelegramProxy;
        cfg.EnsureValidDefaults();

        PortBox.Text = cfg.Port.ToString();
        PoolSizeBox.Text = cfg.PoolSize.ToString();
        FrontingSniBox.Text = cfg.FrontingSni;
        DcRedirectsBox.Text = cfg.DcRedirects;
        SecretBox.Text = cfg.Secret;
        AutoStartToggle.IsChecked = cfg.AutoStartWithApp;
        AllowLanToggle.IsChecked = cfg.AllowLanAccess;
        CfH2MediaToggle.IsChecked = cfg.EnableCfH2Media;
        CfFallbackToggle.IsChecked = cfg.EnableCfProxyFallback;
        DisableCfTlsToggle.IsChecked = cfg.DisableCfTls;
        CfCustomDomainsBox.Text = cfg.CfProxyCustomDomains;
        CfWorkerDomainsBox.Text = cfg.CfWorkerDomains;
        ProxyLinkBox.Text = _controller.GetTgProxyLink();
        UpdateQrCode(ProxyLinkBox.Text, cfg.AllowLanAccess);

        var host = cfg.AllowLanAccess ? MtProtoProtocol.ResolveLinkHost("0.0.0.0") : "127.0.0.1";
        AddressBadgeText.Text = $"{host}:{cfg.Port}";
    }

    private void UpdateQrCode(string link, bool isLanMode)
    {
        TgQrCaptionText.Text = isLanMode ? "QR · Wi-Fi (LAN)" : "QR · Локальный";
        TgQrHintText.Text = isLanMode
            ? "Отсканируйте телефоном в вашей Wi-Fi сети"
            : "Для телефона включите режим Wi-Fi (LAN) ниже";

        if (string.Equals(_lastQrLink, link, StringComparison.Ordinal))
            return;

        try
        {
            var matrix = QrCodeEncoder.Encode(link);
            TgQrImage.Source = RenderQrBitmap(matrix, pixelsPerModule: 4, quietZone: 2);
            _lastQrLink = link;
        }
        catch
        {
            // Игнорируем ошибку отрисовки QR при некорректной строке
        }
    }

    private static BitmapSource RenderQrBitmap(bool[,] matrix, int pixelsPerModule, int quietZone)
    {
        int n = matrix.GetLength(0);
        int totalModules = n + quietZone * 2;
        int imgSize = totalModules * pixelsPerModule;
        var pixels = new byte[imgSize * imgSize * 4];

        // Заливаем белым
        Array.Fill(pixels, (byte)255);

        for (int my = 0; my < n; my++)
        {
            for (int mx = 0; mx < n; mx++)
            {
                if (!matrix[mx, my])
                    continue;

                int startX = (mx + quietZone) * pixelsPerModule;
                int startY = (my + quietZone) * pixelsPerModule;
                for (int dy = 0; dy < pixelsPerModule; dy++)
                {
                    int rowOffset = (startY + dy) * imgSize * 4;
                    for (int dx = 0; dx < pixelsPerModule; dx++)
                    {
                        int idx = rowOffset + (startX + dx) * 4;
                        pixels[idx] = 20;     // B
                        pixels[idx + 1] = 14; // G
                        pixels[idx + 2] = 11; // R (#0B0E14)
                        pixels[idx + 3] = 255;
                    }
                }
            }
        }

        var bmp = BitmapSource.Create(imgSize, imgSize, 96, 96, PixelFormats.Bgra32, null, pixels, imgSize * 4);
        bmp.Freeze();
        return bmp;
    }

    private void ApplyStatus(TgProxyStatusSnapshot st)
    {
        var activeColor = (System.Windows.Media.Color)FindResource("ActiveColor");
        var warnColor = (System.Windows.Media.Color)FindResource("WarnColor");
        var dangerColor = (System.Windows.Media.Color)FindResource("DangerColor");
        var tgCyan = System.Windows.Media.Color.FromRgb(56, 189, 248);

        switch (st.State)
        {
            case TgProxyState.Running:
                TgPowerCoreBtn.Tag = new SolidColorBrush(activeColor);
                TgOuterRing.Stroke = new SolidColorBrush(activeColor);
                TgAuraInnerStop.Color = activeColor;
                TgCoreAura.Opacity = 0.40;
                TgGlyph.Stroke = new SolidColorBrush(activeColor);
                TgCoreStateText.Text = "Выключить";
                TgCoreSubText.Text = st.StartedAt is { } started
                    ? FormatUptime(DateTimeOffset.Now - started)
                    : "Активен";
                StatusHeadlineText.Text = "Telegram WS Proxy активен";
                RouteSummaryText.Text = $"Последний маршрут: {st.LastRouteSummary}";
                AddressBadgeText.Text = $"{MtProtoProtocol.ResolveLinkHost(st.ListenHost)}:{st.ListenPort}";
                ProxyLinkBox.Text = st.ProxyLink;
                UpdateQrCode(st.ProxyLink, _controller.Settings.TelegramProxy.AllowLanAccess);
                break;

            case TgProxyState.Starting:
            case TgProxyState.Stopping:
                TgPowerCoreBtn.Tag = new SolidColorBrush(warnColor);
                TgOuterRing.Stroke = new SolidColorBrush(warnColor);
                TgAuraInnerStop.Color = warnColor;
                TgCoreAura.Opacity = 0.34;
                TgGlyph.Stroke = new SolidColorBrush(warnColor);
                TgCoreStateText.Text = st.State == TgProxyState.Starting ? "Запуск…" : "Стоп…";
                TgCoreSubText.Text = "MTProto WS";
                StatusHeadlineText.Text = st.State == TgProxyState.Starting
                    ? "Запуск Telegram WS Proxy…"
                    : "Остановка Telegram WS Proxy…";
                break;

            case TgProxyState.Faulted:
                TgPowerCoreBtn.Tag = new SolidColorBrush(dangerColor);
                TgOuterRing.Stroke = new SolidColorBrush(dangerColor);
                TgAuraInnerStop.Color = dangerColor;
                TgCoreAura.Opacity = 0.32;
                TgGlyph.Stroke = new SolidColorBrush(dangerColor);
                TgCoreStateText.Text = "Повторить";
                TgCoreSubText.Text = "Ошибка";
                StatusHeadlineText.Text = "Ошибка Telegram WS Proxy";
                RouteSummaryText.Text = st.ErrorMessage ?? "Не удалось открыть локальный порт.";
                break;

            default:
                TgPowerCoreBtn.Tag = new SolidColorBrush(tgCyan);
                TgOuterRing.Stroke = (System.Windows.Media.Brush)FindResource("BorderBrush");
                TgAuraInnerStop.Color = tgCyan;
                TgCoreAura.Opacity = 0.24;
                TgGlyph.Stroke = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush");
                TgCoreStateText.Text = "Включить";
                TgCoreSubText.Text = "Остановлен";
                StatusHeadlineText.Text = "Telegram WS Proxy остановлен";
                RouteSummaryText.Text = "Работает локально без сторонних серверов и не требует прав администратора";
                ProxyLinkBox.Text = _controller.GetTgProxyLink();
                break;
        }

        MetricConnsText.Text = $"{st.ActiveConnections} / {st.TotalConnections}";
        MetricWsText.Text = $"{st.WsConnections} / {st.FrontingConnections}";
        MetricPoolText.Text = $"pool hits: {st.PoolHits}";
        MetricFallbackText.Text = $"{st.H2MediaConnections} / {st.CfProxyConnections}";
        MetricH2ReqText.Text = $"H2 запросов: {st.H2MediaRequests} · TCP: {st.TcpFallbackConnections}";
        MetricTrafficText.Text = $"{TgWsProxyService.FormatBytes(st.BytesUp)} / {TgWsProxyService.FormatBytes(st.BytesDown)}";
        MetricBadText.Text = $"ошибки auth: {st.BadHandshakes}";
    }

    private static string FormatUptime(TimeSpan span) =>
        $"{(int)span.TotalHours:00}:{span.Minutes:00}:{span.Seconds:00}";

    private async void OnToggleProxyClick(object sender, RoutedEventArgs e)
    {
        TgPowerCoreBtn.IsEnabled = false;
        try { await _controller.ToggleTgProxyAsync(); }
        finally { TgPowerCoreBtn.IsEnabled = true; }
    }

    private void OnOpenInTelegramClick(object sender, RoutedEventArgs e) =>
        _controller.OpenTgProxyInTelegram();

    private void OnCopyLinkClick(object sender, RoutedEventArgs e)
    {
        var link = _controller.GetTgProxyLink();
        try
        {
            System.Windows.Clipboard.SetText(link);
            _controller.NotifyToast("Ссылка tg://proxy скопирована в буфер обмена.");
        }
        catch (Exception ex)
        {
            _controller.NotifyToast($"Не удалось скопировать ссылку: {ex.Message}", isError: true);
        }
    }

    private void OnPresetDefaultDcClick(object sender, RoutedEventArgs e)
    {
        DcRedirectsBox.Text = TelegramProxySettings.DefaultDcRedirects;
        _controller.NotifyToast("Выбран стандартный маршрут (DC2 + DC4). Нажмите «Сохранить и применить».");
    }

    private void OnPresetMediaFixClick(object sender, RoutedEventArgs e)
    {
        DcRedirectsBox.Text = TelegramProxySettings.MediaFixDc4Only;
        _controller.NotifyToast("Выбран фикс фото/видео (только DC4). Нажмите «Сохранить и применить».");
    }

    private void OnPresetClearDcClick(object sender, RoutedEventArgs e)
    {
        DcRedirectsBox.Text = string.Empty;
        _controller.NotifyToast("DC-редиректы очищены (будет использоваться CF Proxy / прямой маршрут).");
    }

    private void OnRegenerateSecretClick(object sender, RoutedEventArgs e)
    {
        SecretBox.Text = MtProtoProtocol.GenerateRandomSecretHex();
        _controller.NotifyToast("Сгенерирован новый Secret. Нажмите «Сохранить и применить» и обновите прокси в Telegram.");
    }

    private async void OnSaveSettingsClick(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(PortBox.Text.Trim(), out int port) || port < 1 || port > 65535)
        {
            _controller.NotifyToast("Укажите корректный порт (1–65535).", isError: true);
            return;
        }

        if (!int.TryParse(PoolSizeBox.Text.Trim(), out int poolSize) || poolSize < 0 || poolSize > 16)
        {
            _controller.NotifyToast("Размер пула WS должен быть от 0 до 16.", isError: true);
            return;
        }

        var secretText = SecretBox.Text.Trim();
        if (!MtProtoProtocol.TryParseSecret(secretText, out _))
        {
            _controller.NotifyToast("Secret должен содержать ровно 32 hex-символа (или нажмите «Новый Secret»).", isError: true);
            return;
        }

        if (secretText.StartsWith("dd", StringComparison.OrdinalIgnoreCase) && secretText.Length == 34)
            secretText = secretText[2..];

        var cfg = _controller.Settings.TelegramProxy;
        cfg.Port = port;
        cfg.PoolSize = poolSize;
        cfg.FrontingSni = string.IsNullOrWhiteSpace(FrontingSniBox.Text) ? "sprinthost.ru" : FrontingSniBox.Text.Trim();
        cfg.DcRedirects = DcRedirectsBox.Text.Trim();
        cfg.Secret = secretText.ToLowerInvariant();
        cfg.AutoStartWithApp = AutoStartToggle.IsChecked == true;
        cfg.AllowLanAccess = AllowLanToggle.IsChecked == true;
        cfg.EnableCfH2Media = CfH2MediaToggle.IsChecked == true;
        cfg.EnableCfProxyFallback = CfFallbackToggle.IsChecked == true;
        cfg.DisableCfTls = DisableCfTlsToggle.IsChecked == true;
        cfg.CfProxyCustomDomains = CfCustomDomainsBox.Text.Trim();
        cfg.CfWorkerDomains = CfWorkerDomainsBox.Text.Trim();

        _controller.SaveSettings();
        SyncSettingsToUi();

        if (SystemToolsService.IsAdministrator())
            await SystemToolsService.EnsureTelegramFirewallRuleAsync(cfg.Port, cfg.AllowLanAccess);

        if (_controller.TgProxy.CurrentStatus.State == TgProxyState.Running)
            await _controller.RestartTgProxyIfRunningAsync();
        else
            _controller.NotifyToast(cfg.AllowLanAccess
                ? $"Настройки сохранены, порт {cfg.Port} открыт в Firewall для Wi-Fi."
                : "Настройки Telegram WS Proxy сохранены.");
    }

    private async void OnProbeDcsClick(object sender, RoutedEventArgs e)
    {
        if (_probingDcs)
            return;

        _probingDcs = true;
        ProbeDcsBtn.IsEnabled = false;
        RadarSummaryText.Text = "Сканирую WebSocket-маршруты (Direct / Fronting / CF Proxy) для DC1–DC5…";

        foreach (var (_, card) in _dcCards)
        {
            card.Dot.Fill = (System.Windows.Media.Brush)FindResource("WarnBrush");
            card.BestText.Text = "Проверка…";
            card.BestText.Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush");
        }

        try
        {
            var results = await _controller.TgProxy.ProbeTelegramDcsAsync(_controller.Settings.TelegramProxy);
            int okCount = 0;

            foreach (var r in results)
            {
                if (r.AnyOk) okCount++;
                if (_dcCards.TryGetValue(r.DcId, out var card))
                {
                    card.Dot.Fill = (System.Windows.Media.Brush)FindResource(r.AnyOk ? "ActiveBrush" : "DangerBrush");
                    card.BestText.Text = r.BestRoute;
                    card.BestText.ToolTip = r.BestRoute;
                    card.BestText.Foreground = (System.Windows.Media.Brush)FindResource(r.AnyOk ? "ActiveBrush" : "DangerBrush");

                    var dStr = r.DirectWsOk ? $"D:{r.DirectWsMs}ms" : "D:×";
                    var fStr = r.FrontingWsOk ? $"F:{r.FrontingWsMs}ms" : "F:×";
                    var cStr = r.CfProxyOk ? $"CF:{r.CfProxyMs}ms" : "CF:×";
                    card.DetailText.Text = $"{dStr} · {fStr} · {cStr}";
                    card.DetailText.ToolTip = $"IP: {r.TargetIp} | Direct: {dStr}, Fronting: {fStr}, CF: {cStr}";
                }
            }

            RadarSummaryText.Text = $"Доступно {okCount} из 5 дата-центров Telegram по WebSocket (обновлено в {DateTime.Now:HH:mm:ss})";
        }
        finally
        {
            _probingDcs = false;
            ProbeDcsBtn.IsEnabled = true;
        }
    }
}
