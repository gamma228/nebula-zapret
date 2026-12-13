using System.Net;
using System.Windows;
using System.Windows.Controls;
using Nebula.Core.Diagnostics;
using Nebula.Core.SystemTools;

namespace Nebula.App.Views;

public partial class DnsView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;
    private readonly Dictionary<string, TextBlock> _providerBenchLabels = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<HostPinEntry> _hostPins = [];

    public DnsView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;
        RefreshAdapters();
        RenderProviders(null);
        LoadHostsPins();
    }

    private void RefreshAdapters()
    {
        var adapters = SystemToolsService.GetActiveNetworkAdapters();
        AdapterCombo.ItemsSource = adapters;
        AdapterCombo.SelectedItem = adapters.FirstOrDefault();
        UpdateAdapterSubtitle();
    }

    private void OnRefreshAdaptersClick(object sender, RoutedEventArgs e) => RefreshAdapters();
    private void OnAdapterChanged(object sender, SelectionChangedEventArgs e) => UpdateAdapterSubtitle();

    private void UpdateAdapterSubtitle()
    {
        if (AdapterCombo.SelectedItem is NetworkAdapterInfo nic)
            AdapterStatusText.Text = $"{nic.Description} · Текущий DNS: {nic.CurrentDns}";
        else
            AdapterStatusText.Text = "Активные сетевые адаптеры IPv4 не найдены.";
    }

    private void RenderProviders(IReadOnlyList<DnsBenchmarkResult>? benchResults)
    {
        ProvidersPanel.Children.Clear();
        _providerBenchLabels.Clear();

        var benchMap = benchResults?.ToDictionary(b => b.Provider.Id, StringComparer.OrdinalIgnoreCase);
        var fastestId = benchResults?.FirstOrDefault(b => b.UdpOk || b.DohOk)?.Provider.Id;

        foreach (var provider in DnsManagerService.Providers)
        {
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var titleRow = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal };
            titleRow.Children.Add(new TextBlock
            {
                Text = provider.Name,
                FontSize = 13.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush")
            });

            if (!string.IsNullOrEmpty(provider.PrimaryV4))
            {
                titleRow.Children.Add(new TextBlock
                {
                    Text = $"  {provider.PrimaryV4} / {provider.SecondaryV4}",
                    FontFamily = (System.Windows.Media.FontFamily)FindResource("MonoFont"),
                    FontSize = 12,
                    Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush"),
                    VerticalAlignment = VerticalAlignment.Center
                });
            }

            if (fastestId is not null && provider.Id.Equals(fastestId, StringComparison.OrdinalIgnoreCase))
            {
                titleRow.Children.Add(new Border
                {
                    Background = (System.Windows.Media.Brush)FindResource("ActiveSubtleBrush"),
                    CornerRadius = new CornerRadius(5),
                    Padding = new Thickness(6, 1, 6, 1),
                    Margin = new Thickness(8, 0, 0, 0),
                    Child = new TextBlock
                    {
                        Text = "Самый быстрый",
                        FontSize = 10.5,
                        Foreground = (System.Windows.Media.Brush)FindResource("ActiveBrush")
                    }
                });
            }

            var left = new StackPanel();
            left.Children.Add(titleRow);
            left.Children.Add(new TextBlock
            {
                Text = provider.Description,
                FontSize = 11.5,
                Foreground = (System.Windows.Media.Brush)FindResource("InkMutedBrush"),
                Margin = new Thickness(0, 2, 0, 0)
            });

            string benchText = "—";
            string benchBrush = "InkMutedBrush";
            if (benchMap is not null && benchMap.TryGetValue(provider.Id, out var res))
            {
                benchText = res.Verdict;
                benchBrush = (res.UdpOk || res.DohOk) ? "ActiveBrush" : "DangerBrush";
            }

            var benchLabel = new TextBlock
            {
                Text = benchText,
                FontFamily = (System.Windows.Media.FontFamily)FindResource("MonoFont"),
                FontSize = 12,
                Foreground = (System.Windows.Media.Brush)FindResource(benchBrush),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(12, 0, 14, 0)
            };
            _providerBenchLabels[provider.Id] = benchLabel;

            var applyBtn = new System.Windows.Controls.Button
            {
                Content = string.IsNullOrEmpty(provider.PrimaryV4) ? "Сбросить" : "Применить",
                Style = (Style)FindResource("SecondaryButton"),
                Padding = new Thickness(12, 5, 12, 5)
            };
            var p = provider;
            applyBtn.Click += async (_, _) => await ApplyProviderAsync(p);

            Grid.SetColumn(left, 0);
            Grid.SetColumn(benchLabel, 1);
            Grid.SetColumn(applyBtn, 2);
            grid.Children.Add(left);
            grid.Children.Add(benchLabel);
            grid.Children.Add(applyBtn);

            ProvidersPanel.Children.Add(new Border
            {
                Style = (Style)FindResource("SubCardStyle"),
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(0, 0, 0, 6),
                Child = grid
            });
        }
    }

    private async void OnBenchmarkDnsClick(object sender, RoutedEventArgs e)
    {
        BenchDnsBtn.IsEnabled = false;
        DnsBenchSummary.Text = "Измеряю реальную задержку UDP:53 и доступность DoH…";
        foreach (var lbl in _providerBenchLabels.Values)
            lbl.Text = "Замер…";

        try
        {
            var results = await DnsManagerService.BenchmarkAllAsync();
            RenderProviders(results);
            var best = results.FirstOrDefault(r => r.UdpOk || r.DohOk);
            DnsBenchSummary.Text = best is not null
                ? $"Лучший сейчас: {best.Provider.Name} ({best.Verdict})"
                : "Ни один публичный DNS не ответил — проверьте интернет или брандмауэр.";
        }
        finally
        {
            BenchDnsBtn.IsEnabled = true;
        }
    }

    private IReadOnlyList<NetworkAdapterInfo> ResolveTargetAdapters()
    {
        if (AllAdaptersToggle.IsChecked == true)
            return SystemToolsService.GetActiveNetworkAdapters();

        return AdapterCombo.SelectedItem is NetworkAdapterInfo nic ? [nic] : [];
    }

    private async Task ApplyProviderAsync(DnsProviderProfile provider)
    {
        var targets = ResolveTargetAdapters();
        var (ok, msg) = await DnsManagerService.ApplyProfileAsync(
            targets,
            provider,
            enableIpv6: Ipv6Toggle.IsChecked == true,
            enableNativeDoh: NativeDohToggle.IsChecked == true);

        _controller.NotifyToast(msg, !ok);
        RefreshAdapters();
    }

    private async void OnApplyCustomDnsClick(object sender, RoutedEventArgs e)
    {
        var dns1 = CustomDns1Box.Text.Trim();
        var dns2 = CustomDns2Box.Text.Trim();
        var doh = CustomDohBox.Text.Trim();

        if (!IPAddress.TryParse(dns1, out _))
        {
            _controller.NotifyToast("Укажите корректный основной IP-адрес DNS.", isError: true);
            return;
        }

        if (!string.IsNullOrEmpty(dns2) && !IPAddress.TryParse(dns2, out _))
        {
            _controller.NotifyToast("Укажите корректный резервный IP-адрес DNS.", isError: true);
            return;
        }

        var custom = new DnsProviderProfile("custom", "Свой DNS", dns1, dns2, "", "", doh, "Пользовательский DNS");
        await ApplyProviderAsync(custom);
    }

    private async void OnFlushDnsClick(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = await SystemToolsService.FlushDnsAsync();
        _controller.NotifyToast(msg, !ok);
    }

    private void LoadHostsPins()
    {
        _hostPins.Clear();
        _hostPins.AddRange(SystemToolsService.ReadManagedHostsPins());
        RenderHostPins();
    }

    private void RenderHostPins()
    {
        HostPinsPanel.Children.Clear();

        if (_hostPins.Count == 0)
        {
            HostPinsPanel.Children.Add(new TextBlock
            {
                Text = "Пока нет записей Nebula в файле hosts.",
                FontSize = 12,
                Foreground = (System.Windows.Media.Brush)FindResource("InkMutedBrush")
            });
            return;
        }

        for (int i = 0; i < _hostPins.Count; i++)
        {
            var pin = _hostPins[i];
            int idx = i;

            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var ip = new TextBlock
            {
                Text = pin.Ip,
                FontFamily = (System.Windows.Media.FontFamily)FindResource("MonoFont"),
                FontSize = 12.5,
                Foreground = (System.Windows.Media.Brush)FindResource("AccentBrush"),
                VerticalAlignment = VerticalAlignment.Center
            };
            var dom = new TextBlock
            {
                Text = string.IsNullOrWhiteSpace(pin.Comment) ? pin.Domain : $"{pin.Domain}  —  {pin.Comment}",
                FontSize = 12.5,
                Foreground = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush"),
                VerticalAlignment = VerticalAlignment.Center
            };
            var del = new System.Windows.Controls.Button
            {
                Content = "Удалить",
                Style = (Style)FindResource("DangerButton"),
                Padding = new Thickness(10, 4, 10, 4)
            };
            del.Click += (_, _) => { _hostPins.RemoveAt(idx); RenderHostPins(); };

            Grid.SetColumn(ip, 0);
            Grid.SetColumn(dom, 1);
            Grid.SetColumn(del, 2);
            row.Children.Add(ip);
            row.Children.Add(dom);
            row.Children.Add(del);

            HostPinsPanel.Children.Add(new Border
            {
                Style = (Style)FindResource("SubCardStyle"),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 0, 0, 6),
                Child = row
            });
        }
    }

    private void OnAddHostPinClick(object sender, RoutedEventArgs e)
    {
        var ip = HostIpBox.Text.Trim();
        var domain = NetworkProbeService.CleanHost(HostDomainBox.Text);
        var comment = HostCommentBox.Text.Trim();

        if (!IPAddress.TryParse(ip, out _))
        {
            _controller.NotifyToast("Укажите корректный IPv4/IPv6 адрес.", isError: true);
            return;
        }

        if (string.IsNullOrWhiteSpace(domain) || !domain.Contains('.'))
        {
            _controller.NotifyToast("Укажите корректный домен.", isError: true);
            return;
        }

        _hostPins.Add(new HostPinEntry(ip, domain, string.IsNullOrWhiteSpace(comment) ? null : comment));
        RenderHostPins();
    }

    private async void OnSaveHostsClick(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = SystemToolsService.SaveManagedHostsPins(_hostPins);
        if (ok)
            await SystemToolsService.FlushDnsAsync();
        _controller.NotifyToast(msg, !ok);
    }
}
