using System.Text;
using System.Windows;
using System.Windows.Controls;
using Nebula.Core.Engine;
using Nebula.Core.Models;

namespace Nebula.App.Views;

public partial class OrchestratorView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;
    private readonly List<string> _orderedRecipeIds = [];
    private readonly HashSet<string> _enabledRecipeIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly System.Windows.Threading.DispatcherTimer _eventsTimer;
    private volatile bool _eventsDirty;
    private bool _suppress;

    public OrchestratorView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;

        FailsCombo.ItemsSource = new[] { 1, 2, 3, 4, 5, 6, 8 };
        WindowCombo.ItemsSource = new[] { 30, 45, 60, 90, 120, 180 };
        RetransCombo.ItemsSource = new[] { 1, 2, 3, 4, 5 };

        LoadFromSettings();

        // Без синхронного Dispatcher.Invoke на пакетном потоке!
        _controller.Engine.OrchestratorEventAdded += _ => _eventsDirty = true;
        _controller.SettingsChanged += () => Dispatcher.BeginInvoke(UpdateSummary);

        _eventsTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(350) };
        _eventsTimer.Tick += (_, _) =>
        {
            if (IsVisible && _eventsDirty)
            {
                _eventsDirty = false;
                RefreshOrchestratorEvents();
            }
        };
        _eventsTimer.Start();

        IsVisibleChanged += (_, _) =>
        {
            if (IsVisible)
            {
                _eventsDirty = false;
                RefreshOrchestratorEvents();
            }
        };
    }

    private void LoadFromSettings()
    {
        _suppress = true;
        var orch = _controller.Settings.Orchestrator;

        FailsCombo.SelectedItem = orch.FailsThreshold;
        if (FailsCombo.SelectedItem is null) FailsCombo.SelectedItem = 3;

        WindowCombo.SelectedItem = orch.WindowSeconds;
        if (WindowCombo.SelectedItem is null) WindowCombo.SelectedItem = 60;

        RetransCombo.SelectedItem = orch.RetransThreshold;
        if (RetransCombo.SelectedItem is null) RetransCombo.SelectedItem = 3;

        CdnGroupToggle.IsChecked = orch.EnableSmartCdnGrouping;
        ResetToggle.IsChecked = orch.SendResetOnSilentDrop;
        UdpOrchToggle.IsChecked = orch.EnableUdpOrchestrator;
        DiscordToggle.IsChecked = orch.DedicatedDiscordProfiles;
        VerboseToggle.IsChecked = orch.VerboseOrchestratorLog;

        _orderedRecipeIds.Clear();
        _enabledRecipeIds.Clear();

        foreach (var id in orch.EnabledRecipes)
        {
            if (OrchestratorBuilder.BuiltInRecipes.Any(r => r.Id.Equals(id, StringComparison.OrdinalIgnoreCase))
                && !_orderedRecipeIds.Contains(id, StringComparer.OrdinalIgnoreCase))
            {
                _orderedRecipeIds.Add(id);
                _enabledRecipeIds.Add(id);
            }
        }

        foreach (var r in OrchestratorBuilder.BuiltInRecipes)
        {
            if (!_orderedRecipeIds.Contains(r.Id, StringComparer.OrdinalIgnoreCase))
                _orderedRecipeIds.Add(r.Id);
        }

        _suppress = false;
        RenderRecipeList();
        UpdateSummary();
    }

    private void RenderRecipeList()
    {
        RecipesPanel.Children.Clear();
        var byId = OrchestratorBuilder.BuiltInRecipes.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);

        int activeIndex = 0;
        for (int i = 0; i < _orderedRecipeIds.Count; i++)
        {
            var id = _orderedRecipeIds[i];
            if (!byId.TryGetValue(id, out var recipe))
                continue;

            int pos = i;
            bool isEnabled = _enabledRecipeIds.Contains(id);
            if (isEnabled) activeIndex++;

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var toggle = new System.Windows.Controls.CheckBox
            {
                Style = (Style)FindResource("NebulaToggle"),
                IsChecked = isEnabled,
                Margin = new Thickness(0, 0, 12, 0)
            };
            toggle.Click += (_, _) =>
            {
                if (toggle.IsChecked == true)
                {
                    _enabledRecipeIds.Add(id);
                }
                else
                {
                    if (_enabledRecipeIds.Count <= 2)
                    {
                        toggle.IsChecked = true;
                        _controller.NotifyToast("В кольце оркестратора должно оставаться минимум 2 рецепта.", isError: true);
                        return;
                    }

                    _enabledRecipeIds.Remove(id);
                }

                PersistRecipeOrder();
                RenderRecipeList();
            };

            var titleRow = new WrapPanel { Orientation = System.Windows.Controls.Orientation.Horizontal };
            titleRow.Children.Add(new TextBlock
            {
                Text = isEnabled ? $"#{activeIndex}  {recipe.Name}" : recipe.Name,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = (System.Windows.Media.Brush)FindResource(isEnabled ? "InkPrimaryBrush" : "InkMutedBrush"),
                VerticalAlignment = VerticalAlignment.Center
            });
            titleRow.Children.Add(new Border
            {
                Background = (System.Windows.Media.Brush)FindResource("SurfaceBrush"),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(8, 0, 0, 0),
                Child = new TextBlock
                {
                    Text = recipe.Tag,
                    FontSize = 10.5,
                    Foreground = (System.Windows.Media.Brush)FindResource("AccentBrush")
                }
            });
            if (recipe.NativeRecipe.SplitTlsRecord)
            {
                titleRow.Children.Add(new Border
                {
                    Background = (System.Windows.Media.Brush)FindResource("SurfaceBrush"),
                    CornerRadius = new CornerRadius(5),
                    Padding = new Thickness(6, 2, 6, 2),
                    Margin = new Thickness(6, 0, 0, 0),
                    Child = new TextBlock
                    {
                        Text = "Full-Stream",
                        FontSize = 10,
                        Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush")
                    }
                });
            }

            var textStack = new StackPanel();
            textStack.Children.Add(titleRow);
            textStack.Children.Add(new TextBlock
            {
                Text = recipe.Description,
                FontSize = 11.5,
                Foreground = (System.Windows.Media.Brush)FindResource("InkSecondaryBrush"),
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 3, 0, 0)
            });

            var orderButtons = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            var upBtn = new System.Windows.Controls.Button
            {
                Content = "↑",
                Style = (Style)FindResource("SecondaryButton"),
                Padding = new Thickness(8, 3, 8, 3),
                Margin = new Thickness(8, 0, 4, 0),
                IsEnabled = pos > 0
            };
            upBtn.Click += (_, _) => MoveRecipe(pos, pos - 1);

            var downBtn = new System.Windows.Controls.Button
            {
                Content = "↓",
                Style = (Style)FindResource("SecondaryButton"),
                Padding = new Thickness(8, 3, 8, 3),
                IsEnabled = pos < _orderedRecipeIds.Count - 1
            };
            downBtn.Click += (_, _) => MoveRecipe(pos, pos + 1);

            orderButtons.Children.Add(upBtn);
            orderButtons.Children.Add(downBtn);

            Grid.SetColumn(toggle, 0);
            Grid.SetColumn(textStack, 1);
            Grid.SetColumn(orderButtons, 2);
            grid.Children.Add(toggle);
            grid.Children.Add(textStack);
            grid.Children.Add(orderButtons);

            RecipesPanel.Children.Add(new Border
            {
                Style = (Style)FindResource("SubCardStyle"),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 8),
                BorderBrush = (System.Windows.Media.Brush)FindResource(isEnabled ? "BorderBrush" : "SurfaceBrush"),
                Child = grid
            });
        }
    }

    private void MoveRecipe(int from, int to)
    {
        if (to < 0 || to >= _orderedRecipeIds.Count)
            return;

        (_orderedRecipeIds[from], _orderedRecipeIds[to]) = (_orderedRecipeIds[to], _orderedRecipeIds[from]);
        PersistRecipeOrder();
        RenderRecipeList();
    }

    private void PersistRecipeOrder()
    {
        _controller.Settings.Orchestrator.EnabledRecipes = _orderedRecipeIds
            .Where(id => _enabledRecipeIds.Contains(id))
            .ToList();
        _controller.SaveSettings();
        UpdateSummary();
    }

    private void UpdateSummary()
    {
        var o = _controller.Settings.Orchestrator;
        var rst = o.SendResetOnSilentDrop ? "быстрый RST вкл" : "бесшовный автоподбор";
        ProfileSummaryText.Text = $"Активно рецептов: {o.EnabledRecipes.Count}/{OrchestratorBuilder.BuiltInRecipes.Count} · Порог: {o.FailsThreshold} сб. / {o.WindowSeconds}с · Ретрансмиты: {o.RetransThreshold} · {rst}";
    }

    private void OnRingCompactClick(object sender, RoutedEventArgs e) => ApplyRecipeRingPreset(OrchestratorBuilder.CompactUniversalRecipeIds, "Кольцо «Компактный (6 универсальных)» выбрано.");
    private void OnRingUniversalClick(object sender, RoutedEventArgs e) => ApplyRecipeRingPreset(OrchestratorBuilder.DefaultUniversalRecipeIds, "Кольцо «Универсальный (16 zero-overhead)» выбрано.");
    private void OnRingAllFastClick(object sender, RoutedEventArgs e) => ApplyRecipeRingPreset(OrchestratorBuilder.AllFastZeroOverheadRecipeIds, "Кольцо «Все быстрые (22 zero-overhead)» выбрано.");
    private void OnRingAllFullClick(object sender, RoutedEventArgs e) => ApplyRecipeRingPreset(OrchestratorBuilder.BuiltInRecipes.Select(r => r.Id), "Кольцо «Полный арсенал (все 25 рецептов)» выбрано.");

    private void ApplyRecipeRingPreset(IEnumerable<string> recipeIds, string toast)
    {
        _controller.Settings.Orchestrator.EnabledRecipes = recipeIds.ToList();
        _controller.SaveSettings();
        LoadFromSettings();
        _controller.NotifyToast(toast);
    }

    private void OnFastProfileClick(object sender, RoutedEventArgs e) => ApplySensitivity(2, 45, 2, false, "Профиль «Быстрая реакция» применён.");
    private void OnBalancedProfileClick(object sender, RoutedEventArgs e) => ApplySensitivity(2, 60, 3, false, "Профиль «Сбалансированный» применён.");
    private void OnGentleProfileClick(object sender, RoutedEventArgs e) => ApplySensitivity(4, 90, 4, false, "Профиль «Бережный» применён.");

    private void ApplySensitivity(int fails, int window, int retrans, bool reset, string toast)
    {
        var o = _controller.Settings.Orchestrator;
        o.FailsThreshold = fails;
        o.WindowSeconds = window;
        o.RetransThreshold = retrans;
        o.SendResetOnSilentDrop = reset;
        _controller.SaveSettings();
        LoadFromSettings();
        _controller.NotifyToast(toast);
    }

    private void OnParamChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppress || !IsLoaded)
            return;

        SaveDetectorParams();
    }

    private void OnToggleChanged(object sender, RoutedEventArgs e)
    {
        if (_suppress || !IsLoaded)
            return;

        SaveDetectorParams();
    }

    private void SaveDetectorParams()
    {
        var o = _controller.Settings.Orchestrator;
        if (FailsCombo.SelectedItem is int f) o.FailsThreshold = f;
        if (WindowCombo.SelectedItem is int w) o.WindowSeconds = w;
        if (RetransCombo.SelectedItem is int r) o.RetransThreshold = r;
        o.EnableSmartCdnGrouping = CdnGroupToggle.IsChecked == true;
        o.SendResetOnSilentDrop = ResetToggle.IsChecked == true;
        o.EnableUdpOrchestrator = UdpOrchToggle.IsChecked == true;
        o.DedicatedDiscordProfiles = DiscordToggle.IsChecked == true;
        o.VerboseOrchestratorLog = VerboseToggle.IsChecked == true;
        _controller.SaveSettings();
        UpdateSummary();
    }

    private async void OnApplyChangesClick(object sender, RoutedEventArgs e)
    {
        SaveDetectorParams();
        PersistRecipeOrder();
        await _controller.ActivateSmartOrchestratorAsync(startIfStopped: _controller.Engine.CurrentStatus.State == EngineState.Running);
    }

    private async void OnActivateOrchestratorClick(object sender, RoutedEventArgs e)
    {
        ActivateOrchBtn.IsEnabled = false;
        try
        {
            SaveDetectorParams();
            PersistRecipeOrder();
            await _controller.ActivateSmartOrchestratorAsync(startIfStopped: true);
        }
        finally
        {
            ActivateOrchBtn.IsEnabled = true;
        }
    }

    private void OnCopyCompiledClick(object sender, RoutedEventArgs e)
    {
        var compiled = _controller.Orchestrator.Build(_controller.Settings);
        System.Windows.Clipboard.SetText(compiled.CommandPreview);
        _controller.NotifyToast("Команда умного оркестратора скопирована в буфер обмена.");
    }

    private async void OnResetMemoryClick(object sender, RoutedEventArgs e)
    {
        _controller.Engine.ClearOrchestratorEvents();
        EventsBox.Text = "Память обученных доменов очищена.";
        if (_controller.Engine.CurrentStatus.State == EngineState.Running)
            await _controller.ActivateSmartOrchestratorAsync(startIfStopped: true);
        else
            _controller.NotifyToast("Обученная память оркестратора очищена.");
    }

    private void RefreshOrchestratorEvents()
    {
        var sb = new StringBuilder();
        var learned = _controller.Engine.GetLearnedDomains();
        if (learned.Count > 0)
        {
            sb.AppendLine("=== Обученные домены / CDN ===");
            foreach (var d in learned.Take(12))
            {
                var status = d.IsLocked ? "ЗАКРЕПЛЁН" : "подбор";
                sb.AppendLine($"  {d.Host}  ->  Рецепт #{d.StrategyNumber} [{status}]");
            }
            sb.AppendLine();
        }

        sb.AppendLine("=== Лента событий ===");
        foreach (var item in _controller.Engine.GetOrchestratorEvents().TakeLast(25))
            sb.AppendLine($"[{item.Timestamp:HH:mm:ss}] {item.Message}");

        EventsBox.Text = sb.ToString();
        EventsBox.ScrollToEnd();
    }
}
