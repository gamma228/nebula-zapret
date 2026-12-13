using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Shapes;
using Nebula.Core.Diagnostics;
using Nebula.Core.SystemTools;

namespace Nebula.App.Views;

public partial class NetworkView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;
    private bool _loadedOnce;

    public NetworkView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;

        Loaded += async (_, _) =>
        {
            if (!_loadedOnce)
            {
                _loadedOnce = true;
                await RunAuditAsync();
            }
        };
    }

    private void OnProbeHostKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
            OnProbeRunClick(sender, e);
    }

    private void OnQuickHostClick(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.Button btn && btn.Content is string host)
        {
            ProbeHostBox.Text = host;
            OnProbeRunClick(sender, e);
        }
    }

    private async void OnProbeRunClick(object sender, RoutedEventArgs e)
    {
        var raw = ProbeHostBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(raw))
            return;

        ProbeRunBtn.IsEnabled = false;
        ProbeVerdictText.Text = $"Проверяю {raw}…";
        StageDnsVal.Text = StageTcpVal.Text = StageTlsVal.Text = StageHttpVal.Text = "…";

        try
        {
            var r = await _controller.Probe.ProbeSiteAsync(raw, raw, TimeSpan.FromSeconds(5));

            SetStage(StageDnsVal, r.DnsMs.HasValue ? $"{r.DnsMs} мс" : "Сбой", r.DnsMs.HasValue);
            SetStage(StageTcpVal, r.TcpMs.HasValue ? $"{r.TcpMs} мс" : (r.ReachedStage == ProbeStage.Dns ? "—" : "Сбой"), r.TcpMs.HasValue);
            SetStage(StageTlsVal, r.TlsMs.HasValue ? $"{r.TlsMs} мс" : (r.ReachedStage < ProbeStage.Tls ? "—" : "Сбой"), r.TlsMs.HasValue);
            SetStage(StageHttpVal, r.HttpStatusCode.HasValue ? $"HTTP {r.HttpStatusCode}" : (r.ReachedStage < ProbeStage.Http ? "—" : "Сбой"), r.Success);

            var ipInfo = string.IsNullOrEmpty(r.ResolvedIp) ? "" : $" (IP: {r.ResolvedIp})";
            ProbeVerdictText.Text = $"{r.Host}{ipInfo}: {r.Summary}";
            ProbeVerdictText.Foreground = (System.Windows.Media.Brush)FindResource(r.Success ? "ActiveBrush" : "DangerBrush");
        }
        finally
        {
            ProbeRunBtn.IsEnabled = true;
        }
    }

    private void SetStage(TextBlock label, string text, bool ok)
    {
        label.Text = text;
        label.Foreground = text == "—"
            ? (System.Windows.Media.Brush)FindResource("InkMutedBrush")
            : (System.Windows.Media.Brush)FindResource(ok ? "ActiveBrush" : "DangerBrush");
    }

    private async void OnRunAuditClick(object sender, RoutedEventArgs e) => await RunAuditAsync();

    private async Task RunAuditAsync()
    {
        AuditBtn.IsEnabled = false;
        try
        {
            var items = await _controller.Auditor.RunFullAuditAsync();
            AuditListPanel.Children.Clear();

            foreach (var item in items)
            {
                var dotColor = item.Severity switch
                {
                    CheckSeverity.Ok => "ActiveBrush",
                    CheckSeverity.Warning => "WarnBrush",
                    _ => "DangerBrush"
                };

                var row = new Grid();
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                var dot = new Ellipse
                {
                    Width = 8,
                    Height = 8,
                    Fill = (System.Windows.Media.Brush)FindResource(dotColor),
                    VerticalAlignment = VerticalAlignment.Top,
                    Margin = new Thickness(0, 5, 10, 0)
                };

                var stack = new StackPanel();
                stack.Children.Add(new TextBlock
                {
                    Text = item.Title,
                    FontSize = 13,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = (System.Windows.Media.Brush)FindResource("InkPrimaryBrush")
                });
                stack.Children.Add(new TextBlock
                {
                    Text = item.FixHint is null ? item.Detail : $"{item.Detail} {item.FixHint}",
                    FontSize = 12,
                    Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush"),
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 2, 0, 0)
                });

                Grid.SetColumn(dot, 0);
                Grid.SetColumn(stack, 1);
                row.Children.Add(dot);
                row.Children.Add(stack);

                AuditListPanel.Children.Add(new Border
                {
                    Style = (Style)FindResource("SubCardStyle"),
                    Padding = new Thickness(12, 9, 12, 9),
                    Margin = new Thickness(0, 0, 0, 6),
                    Child = row
                });
            }
        }
        finally
        {
            AuditBtn.IsEnabled = true;
        }
    }

    private async void OnEnableTcpTimestampsClick(object sender, RoutedEventArgs e)
    {
        var (enabled, changed) = await SystemToolsService.EnsureTcpTimestampsEnabledAsync();
        if (enabled)
            _controller.NotifyToast(changed ? "TCP Timestamps включены." : "TCP Timestamps уже включены.");
        else
            _controller.NotifyToast("Не удалось включить TCP Timestamps (нужны права администратора).", isError: true);

        await RunAuditAsync();
    }
}
