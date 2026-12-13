using System.Windows;
using System.Windows.Controls;
using Nebula.Core.Engine;

namespace Nebula.App.Views;

public partial class ListsView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;
    private readonly Dictionary<string, System.Windows.Controls.CheckBox> _packToggles = new(StringComparer.OrdinalIgnoreCase);

    public ListsView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;
        BuildServicePacks();
        LoadFromDisk();
        _controller.SettingsChanged += () => Dispatcher.Invoke(RefreshIpSetInfo);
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
