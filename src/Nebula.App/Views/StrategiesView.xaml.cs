using System.Windows;
using System.Windows.Controls;
using Nebula.Core.Diagnostics;
using Nebula.Core.Engine;
using Nebula.Core.Models;

namespace Nebula.App.Views;

public partial class StrategiesView : System.Windows.Controls.UserControl
{
    private static readonly string[] Categories =
    [
        "Все", "Умные", "Nebula", "Рекомендуемые", "Fake TLS", "Simple Fake", "Альтернативные", "Свои"
    ];

    private readonly AppStateController _controller;
    private CancellationTokenSource? _benchCts;
    private StrategyInfo? _selected;
    private string _activeCategory = "Все";
    private bool _creatingCustom;
    private bool _suppressTuning;

    public StrategiesView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;

        BuildTuningCombos();
        BuildCategoryChips();
        SyncTuningControls();

        _controller.StrategiesChanged += () => Dispatcher.Invoke(RefreshList);
        _controller.SettingsChanged += () => Dispatcher.Invoke(() =>
        {
            SyncTuningControls();
            UpdateInspector();
        });

        RefreshList();
    }

    private void BuildTuningCombos()
    {
        _suppressTuning = true;
        TlsBlobCombo.ItemsSource = StrategyCatalog.TlsFakeBlobOptions;
        QuicBlobCombo.ItemsSource = StrategyCatalog.QuicFakeBlobOptions;
        RepeatsCombo.ItemsSource = new[]
        {
            new EnumOption<RepeatsProfile>(RepeatsProfile.Light, "Лёгкие (×0.6)"),
            new EnumOption<RepeatsProfile>(RepeatsProfile.Normal, "Стандарт (×1.0)"),
            new EnumOption<RepeatsProfile>(RepeatsProfile.Aggressive, "Усиленные (×1.5)")
        };
        QuicModeCombo.ItemsSource = new[]
        {
            new EnumOption<QuicBypassMode>(QuicBypassMode.UpgradeV2, "QUIC v2 Upgrade"),
            new EnumOption<QuicBypassMode>(QuicBypassMode.Standard, "Обычный QUIC"),
            new EnumOption<QuicBypassMode>(QuicBypassMode.BlockForceTcp, "Блок QUIC → быстрый TCP"),
            new EnumOption<QuicBypassMode>(QuicBypassMode.Disabled, "Не трогать QUIC")
        };
        _suppressTuning = false;
    }

    private void SyncTuningControls()
    {
        _suppressTuning = true;
        var t = _controller.Settings.Tuning;

        TlsBlobCombo.SelectedItem = StrategyCatalog.TlsFakeBlobOptions
            .FirstOrDefault(o => o.Id.Equals(t.TlsFakeBlob, StringComparison.OrdinalIgnoreCase))
            ?? StrategyCatalog.TlsFakeBlobOptions[0];

        QuicBlobCombo.SelectedItem = StrategyCatalog.QuicFakeBlobOptions
            .FirstOrDefault(o => o.Id.Equals(t.QuicFakeBlob, StringComparison.OrdinalIgnoreCase))
            ?? StrategyCatalog.QuicFakeBlobOptions[0];

        if (RepeatsCombo.ItemsSource is IEnumerable<EnumOption<RepeatsProfile>> reps)
            RepeatsCombo.SelectedItem = reps.FirstOrDefault(r => r.Value == t.RepeatsProfile);

        if (QuicModeCombo.ItemsSource is IEnumerable<EnumOption<QuicBypassMode>> qm)
            QuicModeCombo.SelectedItem = qm.FirstOrDefault(r => r.Value == t.QuicMode);

        ExtraArgsBox.Text = t.ExtraArguments;
        DebugLogToggle.IsChecked = t.EnableDebugLog;
        _suppressTuning = false;
    }

    private void BuildCategoryChips()
    {
        CategoryChipsPanel.Children.Clear();
        foreach (var cat in Categories)
        {
            bool active = cat == _activeCategory;
            var btn = new System.Windows.Controls.Button
            {
                Content = cat,
                Style = (Style)FindResource(active ? "PrimaryButton" : "SecondaryButton"),
                Padding = new Thickness(9, 4, 9, 4),
                Margin = new Thickness(0, 0, 5, 5),
                FontSize = 11.5
            };
            var c = cat;
            btn.Click += (_, _) =>
            {
                _activeCategory = c;
                BuildCategoryChips();
                RefreshList();
            };
            CategoryChipsPanel.Children.Add(btn);
        }
    }

    private void RefreshList()
    {
        var query = SearchBox.Text.Trim();
        var items = _controller.Strategies
            .Where(s =>
                (_activeCategory == "Все"
                    || (_activeCategory == "Рекомендуемые" && s.IsRecommended)
                    || s.Category.Equals(_activeCategory, StringComparison.OrdinalIgnoreCase))
                && (string.IsNullOrWhiteSpace(query)
                    || s.Name.Contains(query, StringComparison.OrdinalIgnoreCase)
                    || s.Category.Contains(query, StringComparison.OrdinalIgnoreCase)
                    || s.Description.Contains(query, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        StrategyListBox.ItemsSource = items;

        var toSelect = _selected is not null
            ? items.FirstOrDefault(i => i.Id == _selected.Id)
            : items.FirstOrDefault(i => i.Id == _controller.Settings.SelectedStrategyId);

        StrategyListBox.SelectedItem = toSelect ?? items.FirstOrDefault();
    }

    private void OnSearchChanged(object sender, TextChangedEventArgs e) => RefreshList();

    private void OnStrategySelected(object sender, SelectionChangedEventArgs e)
    {
        if (StrategyListBox.SelectedItem is not StrategyInfo info)
            return;

        _creatingCustom = false;
        _selected = info;
        UpdateInspector();
    }

    private void UpdateInspector()
    {
        if (_creatingCustom || _selected is null)
            return;

        InspectorName.Text = _selected.Name;
        InspectorDesc.Text = _selected.Description;
        TsHintText.Text = _selected.IsSmartOrchestrator
            ? "Умный оркестратор Nebula (CDN-группировка)"
            : (_selected.UsesTcpTimestamps ? "Использует tcp_ts" : "Без tcp_ts (badseq)");

        bool isCustom = _selected.IsCustom;
        CustomEditorFields.Visibility = isCustom ? Visibility.Visible : Visibility.Collapsed;
        SaveCustomBtn.Visibility = isCustom ? Visibility.Visible : Visibility.Collapsed;
        DeleteCustomBtn.Visibility = isCustom ? Visibility.Visible : Visibility.Collapsed;
        CloneToCustomBtn.Visibility = isCustom ? Visibility.Collapsed : Visibility.Visible;
        ArgsEditor.IsReadOnly = !isCustom;

        if (isCustom)
        {
            CustomNameBox.Text = _selected.Name;
            CustomDescBox.Text = _selected.Description;
            ArgsLabel.Text = "Параметры нативного пресета Nebula (DSL)";
            ArgsEditor.Text = _selected.RawArguments;
        }
        else
        {
            ArgsLabel.Text = "Конфигурация нативного движка Nebula Core";
            var compiled = _controller.Catalog.Compile(_selected, _controller.Settings);
            ArgsEditor.Text = compiled.CommandPreview;
        }
    }

    private async void OnTuningChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressTuning || !IsLoaded)
            return;

        var t = _controller.Settings.Tuning;
        if (TlsBlobCombo.SelectedItem is BlobOption tls) t.TlsFakeBlob = tls.Id;
        if (QuicBlobCombo.SelectedItem is BlobOption quic) t.QuicFakeBlob = quic.Id;
        if (RepeatsCombo.SelectedItem is EnumOption<RepeatsProfile> rep) t.RepeatsProfile = rep.Value;
        if (QuicModeCombo.SelectedItem is EnumOption<QuicBypassMode> qm) t.QuicMode = qm.Value;

        _controller.SaveSettings();
        UpdateInspector();
        await _controller.RestartIfRunningAsync();
    }

    private async void OnSaveExtraArgsClick(object sender, RoutedEventArgs e)
    {
        _controller.Settings.Tuning.ExtraArguments = ExtraArgsBox.Text.Trim();
        _controller.SaveSettings();
        UpdateInspector();
        _controller.NotifyToast("Дополнительные флаги сохранены.");
        await _controller.RestartIfRunningAsync();
    }

    private async void OnDebugToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressTuning)
            return;

        _controller.Settings.Tuning.EnableDebugLog = DebugLogToggle.IsChecked == true;
        _controller.SaveSettings();
        UpdateInspector();
        await _controller.RestartIfRunningAsync();
    }

    private async void OnApplyAndRunClick(object sender, RoutedEventArgs e)
    {
        if (_selected is null)
            return;

        ApplyAndRunBtn.IsEnabled = false;
        try { await _controller.SelectAndApplyStrategyAsync(_selected.Id, startIfStopped: true); }
        finally { ApplyAndRunBtn.IsEnabled = true; }
    }

    private void OnCopyCommandClick(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(ArgsEditor.Text))
        {
            System.Windows.Clipboard.SetText(ArgsEditor.Text);
            _controller.NotifyToast("Команда скопирована в буфер обмена.");
        }
    }

    private void OnNewCustomClick(object sender, RoutedEventArgs e)
    {
        var baseStrat = _selected ?? _controller.GetSelectedStrategy();
        EnterCustomDraft("Мой пресет", "На основе " + baseStrat.Name, baseStrat.RawArguments);
    }

    private void OnCloneToCustomClick(object sender, RoutedEventArgs e)
    {
        if (_selected is null)
            return;

        EnterCustomDraft(_selected.Name + " (копия)", _selected.Description, _selected.RawArguments);
    }

    private void EnterCustomDraft(string name, string desc, string rawArgs)
    {
        _creatingCustom = true;
        InspectorName.Text = "Новый пользовательский пресет";
        InspectorDesc.Text = "Укажите параметры (poison=badts|badseq|lowttl|autottl|badsum, split=multisplit|disorder|seqoverlap|hostfakesplit, sni=..., repeats=6, ttl=4) и нажмите «Сохранить пресет».";
        CustomEditorFields.Visibility = Visibility.Visible;
        CustomNameBox.Text = name;
        CustomDescBox.Text = desc;
        ArgsLabel.Text = "Параметры нативного пресета Nebula (DSL)";
        ArgsEditor.IsReadOnly = false;
        ArgsEditor.Text = rawArgs;
        SaveCustomBtn.Visibility = Visibility.Visible;
        DeleteCustomBtn.Visibility = Visibility.Collapsed;
        CloneToCustomBtn.Visibility = Visibility.Collapsed;
    }

    private void OnSaveCustomClick(object sender, RoutedEventArgs e)
    {
        var name = CustomNameBox.Text.Trim();
        var raw = ArgsEditor.Text.Trim();
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(raw))
        {
            _controller.NotifyToast("Укажите название и аргументы пресета.", isError: true);
            return;
        }

        string id = !_creatingCustom && _selected is { IsCustom: true }
            ? _selected.Id
            : "custom-" + StrategyCatalog.MakeSlug(name) + "-" + Guid.NewGuid().ToString("N")[..4];

        _controller.Settings.CustomStrategies.RemoveAll(c => c.Id == id);
        _controller.Settings.CustomStrategies.Add(new CustomStrategyDefinition
        {
            Id = id,
            Name = name,
            Description = CustomDescBox.Text.Trim(),
            RawArguments = raw
        });

        _creatingCustom = false;
        _controller.SaveSettings();
        _controller.ReloadStrategies();
        _selected = _controller.Strategies.FirstOrDefault(s => s.Id == id);
        RefreshList();
        _controller.NotifyToast($"Пресет «{name}» сохранён.");
    }

    private void OnDeleteCustomClick(object sender, RoutedEventArgs e)
    {
        if (_selected is not { IsCustom: true })
            return;

        var name = _selected.Name;
        _controller.Settings.CustomStrategies.RemoveAll(c => c.Id == _selected.Id);
        if (_controller.Settings.SelectedStrategyId == _selected.Id)
            _controller.Settings.SelectedStrategyId = "nebula-universal-v14";

        _selected = null;
        _controller.SaveSettings();
        _controller.ReloadStrategies();
        RefreshList();
        _controller.NotifyToast($"Пресет «{name}» удалён.");
    }

    private async void OnBenchmarkClick(object sender, RoutedEventArgs e)
    {
        if (_benchCts is not null)
            return;

        var candidates = _controller.Strategies.Where(s => s.IsRecommended).Take(8).ToList();
        if (candidates.Count == 0)
            candidates = _controller.Strategies.Take(8).ToList();

        BenchPanel.Visibility = Visibility.Visible;
        BenchResultsList.Children.Clear();
        BenchProgress.Value = 0;
        AutoBenchBtn.IsEnabled = false;
        CancelBenchBtn.IsEnabled = true;

        _benchCts = new CancellationTokenSource();
        var progress = new Progress<(int Index, int Total, string Status, StrategyBenchmarkEntry? Completed)>(p =>
        {
            BenchStatusText.Text = $"[{p.Index}/{p.Total}] {p.Status}";
            BenchProgress.Value = p.Total > 0 ? p.Index * 100.0 / p.Total : 0;
        });

        try
        {
            var ranked = await _controller.Probe.BenchmarkStrategiesAsync(
                _controller.Engine,
                candidates,
                _controller.Settings,
                progress,
                _benchCts.Token);

            BenchStatusText.Text = ranked.Count > 0 && ranked[0].PassedCount > 0
                ? $"Лучший пресет: {ranked[0].Strategy.Name} ({ranked[0].PassedCount}/{ranked[0].TotalCount}, ~{ranked[0].AverageLatencyMs} мс)"
                : "Автоподбор завершён — ни один пресет не прошёл пробы (проверьте права администратора).";

            BenchResultsList.Children.Clear();
            foreach (var entry in ranked.Take(6))
            {
                var row = new Grid { Margin = new Thickness(0, 3, 0, 3) };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var label = new TextBlock
                {
                    Text = $"{entry.Strategy.Name} — {entry.Notes}" + (entry.AverageLatencyMs > 0 ? $" ({entry.AverageLatencyMs} мс)" : ""),
                    FontSize = 12.5,
                    Foreground = (System.Windows.Media.Brush)FindResource(entry.PassedCount == entry.TotalCount ? "ActiveBrush" : "InkSecondaryBrush"),
                    VerticalAlignment = VerticalAlignment.Center
                };

                var applyBtn = new System.Windows.Controls.Button
                {
                    Content = "Выбрать",
                    Style = (Style)FindResource("SecondaryButton"),
                    Padding = new Thickness(10, 4, 10, 4),
                    Margin = new Thickness(10, 0, 0, 0)
                };
                var stratId = entry.Strategy.Id;
                applyBtn.Click += async (_, _) => await _controller.SelectAndApplyStrategyAsync(stratId, startIfStopped: true);

                Grid.SetColumn(label, 0);
                Grid.SetColumn(applyBtn, 1);
                row.Children.Add(label);
                row.Children.Add(applyBtn);
                BenchResultsList.Children.Add(row);
            }
        }
        catch (OperationCanceledException)
        {
            BenchStatusText.Text = "Автоподбор отменён.";
        }
        finally
        {
            _benchCts.Dispose();
            _benchCts = null;
            AutoBenchBtn.IsEnabled = true;
            CancelBenchBtn.IsEnabled = false;
        }
    }

    private void OnCancelBenchmarkClick(object sender, RoutedEventArgs e) => _benchCts?.Cancel();

    private sealed record EnumOption<T>(T Value, string Label)
    {
        public override string ToString() => Label;
    }
}
