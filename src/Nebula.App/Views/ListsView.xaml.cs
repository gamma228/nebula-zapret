using System.Windows;
using System.Windows.Controls;
using Nebula.Core.Engine;

namespace Nebula.App.Views;

public partial class ListsView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;
    private readonly Dictionary<string, System.Windows.Controls.CheckBox> _packToggles = new(StringComparer.OrdinalIgnoreCase);
    private bool _sniffing;

    public ListsView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;
        BuildServicePacks();
        LoadFromDisk();
        _controller.SettingsChanged += () => Dispatcher.Invoke(() =>
        {
            CustomBypassBox.Text = _controller.Lists.ReadCustomBypassDomains();
            RefreshIpSetInfo();
        });
    }

    private void BuildServicePacks()
    {
        PacksPanel.Children.Clear();
        _packToggles.Clear();

        var enabled = new HashSet<string>(_controller.Settings.EnabledServicePacks, StringComparer.OrdinalIgnoreCase);

        foreach (var pack in DomainListsManager.BuiltInPacks)
        {
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var textStack = new StackPanel { Margin = new Thickness(0, 0, 10, 0) };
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
                IsChecked = enabled.Contains(pack.Id)
            };

            Grid.SetColumn(textStack, 0);
            Grid.SetColumn(toggle, 1);
            grid.Children.Add(textStack);
            grid.Children.Add(toggle);

            var card = new Border
            {
                Style = (Style)FindResource("SubCardStyle"),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 8),
                Child = grid
            };

            PacksPanel.Children.Add(card);
            _packToggles[pack.Id] = toggle;
        }
    }

    private void LoadFromDisk()
    {
        CustomBypassBox.Text = _controller.Lists.ReadCustomBypassDomains();
        ExcludeBox.Text = _controller.Lists.ReadExcludedDomains();
        RefreshIpSetInfo();
    }

    private void OnSelectAllPacksClick(object sender, RoutedEventArgs e)
    {
        foreach (var cb in _packToggles.Values)
            cb.IsChecked = true;
        _controller.NotifyToast($"Отмечены все {_packToggles.Count} наборов сервисов — нажмите «Сохранить и применить».");
    }

    private void OnSelectBasePacksClick(object sender, RoutedEventArgs e)
    {
        var baseIds = new HashSet<string>(["youtube", "discord", "cloudflare", "games", "social"], StringComparer.OrdinalIgnoreCase);
        foreach (var (id, cb) in _packToggles)
            cb.IsChecked = baseIds.Contains(id);
        _controller.NotifyToast("Выбран базовый набор сервисов — нажмите «Сохранить и применить».");
    }

    private void RefreshIpSetInfo()
    {
        var mode = _controller.Lists.DetectIpSetMode();
        int count = _controller.Lists.CountIpSetEntries();
        IpSetInfoTitle.Text = $"IP-набор ipset-all.txt — режим {mode}";
        IpSetInfoSub.Text = mode switch
        {
            Core.Models.IpSetMode.Loaded => $"Загружено {count:N0} подсетей (Cloudflare, облака, игровые серверы).",
            Core.Models.IpSetMode.Any => "Пустой файл: IP-правила применяются ко всем адресам, кроме исключений.",
            _ => "IP-фильтрация отключена (используются только списки доменов)."
        };
    }

    private async void OnSniffScanClick(object sender, RoutedEventArgs e)
    {
        if (_sniffing)
            return;

        _sniffing = true;
        SniffScanBtn.IsEnabled = false;
        SniffShowLiveBtn.IsEnabled = false;
        try
        {
            var results = await _controller.Sniffer.CaptureNewDomainsAsync(
                durationSeconds: 12,
                onSecondsRemaining: rem => Dispatcher.Invoke(() =>
                {
                    SniffScanBtn.Content = rem > 0 ? $"Сканирую ({rem}с)…" : "Обработка…";
                    SnifferStatusText.Text = rem > 0
                        ? $"Откройте сейчас проблемную игру или сайт! Осталось {rem} сек…"
                        : "Анализирую новые домены (DNS + SNI)…";
                }));

            RenderSniffedDomains(results, isScan: true);
        }
        finally
        {
            _sniffing = false;
            SniffScanBtn.Content = "Сканировать 12с";
            SniffScanBtn.IsEnabled = true;
            SniffShowLiveBtn.IsEnabled = true;
        }
    }

    private void OnShowLiveSniffedClick(object sender, RoutedEventArgs e)
    {
        var snapshot = _controller.Sniffer.GetSnapshot();
        RenderSniffedDomains(snapshot, isScan: false);
    }

    private void RenderSniffedDomains(IReadOnlyList<SniffedDomainEntry> entries, bool isScan)
    {
        SnifferResultsPanel.Children.Clear();

        if (entries.Count == 0)
        {
            SnifferResultsContainer.Visibility = Visibility.Collapsed;
            SnifferStatusText.Text = isScan
                ? "Новых доменов за 12 секунд не обнаружено — попробуйте запустить сканирование и сразу перезагрузить страницу/игру."
                : "В текущем журнале пока нет зафиксированных доменов (включите обход или нажмите «Сканировать 12с»).";
            return;
        }

        SnifferResultsContainer.Visibility = Visibility.Visible;
        SnifferStatusText.Text = $"Обнаружено доменов: {entries.Count}. Нажмите «+ В обход» напротив нужного CDN игры или сайта.";

        foreach (var item in entries)
        {
            var row = new Grid { Margin = new Thickness(0, 3, 0, 3) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var domainText = new TextBlock
            {
                Text = item.Domain,
                FontFamily = (System.Windows.Media.FontFamily)FindResource("MonoFont"),
                FontSize = 12,
                Foreground = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush"),
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis,
                Margin = new Thickness(0, 0, 10, 0)
            };

            var sourceText = new TextBlock
            {
                Text = $"{item.Source} · {item.HitCount}",
                FontSize = 11,
                Foreground = (System.Windows.Media.Brush)FindResource("InkMutedBrush"),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0)
            };

            Grid.SetColumn(domainText, 0);
            Grid.SetColumn(sourceText, 1);
            row.Children.Add(domainText);
            row.Children.Add(sourceText);

            if (item.AlreadyInBypass)
            {
                var badge = new TextBlock
                {
                    Text = "Уже в обходе",
                    FontSize = 11.5,
                    Foreground = (System.Windows.Media.Brush)FindResource("ActiveBrush"),
                    VerticalAlignment = VerticalAlignment.Center
                };
                Grid.SetColumn(badge, 2);
                row.Children.Add(badge);
            }
            else if (item.AlreadyExcluded)
            {
                var badge = new TextBlock
                {
                    Text = "В исключениях",
                    FontSize = 11.5,
                    Foreground = (System.Windows.Media.Brush)FindResource("WarnBrush"),
                    VerticalAlignment = VerticalAlignment.Center
                };
                Grid.SetColumn(badge, 2);
                row.Children.Add(badge);
            }
            else
            {
                var addBtn = new System.Windows.Controls.Button
                {
                    Content = "+ В обход",
                    Style = (Style)FindResource("SecondaryButton"),
                    Padding = new Thickness(10, 4, 10, 4),
                    FontSize = 11.5
                };
                var domain = item.Domain;
                addBtn.Click += async (_, _) =>
                {
                    addBtn.IsEnabled = false;
                    await _controller.AddDomainToBypassAsync(domain);
                    addBtn.Content = "Добавлен";
                };
                Grid.SetColumn(addBtn, 2);
                row.Children.Add(addBtn);
            }

            SnifferResultsPanel.Children.Add(row);
        }
    }

    private void OnAddRuExclusionsClick(object sender, RoutedEventArgs e)
    {
        ExcludeBox.Text = _controller.Lists.MergeRussianSafeExclusions(ExcludeBox.Text);
        _controller.NotifyToast("Добавлены российские банки и Госуслуги. Нажмите «Сохранить и применить».");
    }

    private async void OnSaveApplyClick(object sender, RoutedEventArgs e)
    {
        SaveApplyBtn.IsEnabled = false;
        try
        {
            var enabledPacks = _packToggles
                .Where(kv => kv.Value.IsChecked == true)
                .Select(kv => kv.Key)
                .ToList();

            _controller.Settings.EnabledServicePacks = enabledPacks;
            _controller.Lists.SaveBypassDomains(enabledPacks, CustomBypassBox.Text);
            _controller.Lists.SaveExcludedDomains(ExcludeBox.Text);
            _controller.SaveSettings();

            CustomBypassBox.Text = _controller.Lists.ReadCustomBypassDomains();
            ExcludeBox.Text = _controller.Lists.ReadExcludedDomains();

            _controller.NotifyToast("Списки доменов сохранены.");
            await _controller.RestartIfRunningAsync();
        }
        finally
        {
            SaveApplyBtn.IsEnabled = true;
        }
    }

    private async void OnUpdateIpSetClick(object sender, RoutedEventArgs e)
    {
        UpdateIpSetBtn.IsEnabled = false;
        UpdateIpSetBtn.Content = "Загрузка…";
        try
        {
            var (ok, msg) = await _controller.Lists.UpdateIpSetOnlineAsync();
            if (ok)
            {
                _controller.Settings.IpSetMode = Core.Models.IpSetMode.Loaded;
                _controller.SaveSettings();
                RefreshIpSetInfo();
                await _controller.RestartIfRunningAsync();
            }

            _controller.NotifyToast(msg, !ok);
        }
        finally
        {
            UpdateIpSetBtn.Content = "Обновить IPSet из GitHub";
            UpdateIpSetBtn.IsEnabled = true;
        }
    }
}
