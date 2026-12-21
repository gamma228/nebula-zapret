using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Nebula.Core.Engine;

namespace Nebula.App.Views;

public partial class LogsView : System.Windows.Controls.UserControl
{
    private const int MaxDisplayedLines = 800;

    private readonly AppStateController _controller;
    private readonly ConcurrentQueue<LogEntry> _pending = new();
    private readonly ObservableCollection<string> _visibleLines = [];
    private readonly DispatcherTimer _flushTimer;
    private bool _needsFullRebuild = true;

    public LogsView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;
        LogListBox.ItemsSource = _visibleLines;

        // Никакого синхронного Dispatcher.Invoke на горячем потоке! Только lock-free очередь.
        _controller.Engine.LogAdded += OnLogAdded;

        _flushTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _flushTimer.Tick += (_, _) => FlushPendingIfVisible();
        _flushTimer.Start();

        IsVisibleChanged += (_, _) =>
        {
            if (IsVisible)
            {
                _needsFullRebuild = true;
                FlushPendingIfVisible();
            }
        };
    }

    private void OnLogAdded(LogEntry entry)
    {
        _pending.Enqueue(entry);
        while (_pending.Count > MaxDisplayedLines * 2 && _pending.TryDequeue(out _)) { }
    }

    private void FlushPendingIfVisible()
    {
        if (!IsVisible)
            return;

        if (_needsFullRebuild)
        {
            _needsFullRebuild = false;
            while (_pending.TryDequeue(out _)) { }
            RebuildVisibleLines();
            return;
        }

        if (_pending.IsEmpty)
            return;

        int added = 0;
        while (added < 200 && _pending.TryDequeue(out var entry))
        {
            if (!MatchesFilter(entry))
                continue;

            _visibleLines.Add(FormatEntry(entry));
            added++;
        }

        while (_visibleLines.Count > MaxDisplayedLines)
            _visibleLines.RemoveAt(0);

        if (added > 0 && _visibleLines.Count > 0)
            LogListBox.ScrollIntoView(_visibleLines[^1]);
    }

    private void RebuildVisibleLines()
    {
        _visibleLines.Clear();
        var filtered = _controller.Engine.GetLogs()
            .Where(MatchesFilter)
            .TakeLast(MaxDisplayedLines);

        foreach (var entry in filtered)
            _visibleLines.Add(FormatEntry(entry));

        if (_visibleLines.Count > 0)
            LogListBox.ScrollIntoView(_visibleLines[^1]);
    }

    private bool MatchesFilter(LogEntry entry)
    {
        int mode = FilterCombo.SelectedIndex;
        if (mode == 1 && !entry.Source.Equals("Nebula", StringComparison.OrdinalIgnoreCase) && !entry.Source.Equals("System", StringComparison.OrdinalIgnoreCase))
            return false;
        if (mode == 2 && !entry.Source.Equals("NebulaEngine", StringComparison.OrdinalIgnoreCase) && !entry.Source.Equals("Orchestrator", StringComparison.OrdinalIgnoreCase))
            return false;
        if (mode == 3 && entry.Level is not (LogLevel.Warning or LogLevel.Error))
            return false;

        var query = SearchBox.Text.Trim();
        if (!string.IsNullOrEmpty(query)
            && !entry.Message.Contains(query, StringComparison.OrdinalIgnoreCase)
            && !entry.Source.Contains(query, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    private static string FormatEntry(LogEntry e)
    {
        var tag = e.Level switch
        {
            LogLevel.Error => "ERR",
            LogLevel.Warning => "WRN",
            LogLevel.Engine => "ENG",
            _ => "INF"
        };
        return $"[{e.Timestamp:HH:mm:ss}] [{tag}] [{e.Source}] {e.Message}";
    }

    private string BuildFullLogText()
    {
        var sb = new StringBuilder();
        foreach (var entry in _controller.Engine.GetLogs())
        {
            if (MatchesFilter(entry))
                sb.AppendLine(FormatEntry(entry));
        }

        return sb.ToString();
    }

    private void OnFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded)
            RebuildVisibleLines();
    }

    private void OnSearchChanged(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded)
            RebuildVisibleLines();
    }

    private void OnCopyClick(object sender, RoutedEventArgs e)
    {
        var text = BuildFullLogText();
        if (!string.IsNullOrEmpty(text))
        {
            System.Windows.Clipboard.SetText(text);
            _controller.NotifyToast("Журнал скопирован в буфер обмена.");
        }
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(_controller.Paths.LogsDir);
        var file = Path.Combine(_controller.Paths.LogsDir, $"nebula-{DateTime.Now:yyyyMMdd-HHmmss}.log");
        File.WriteAllText(file, BuildFullLogText(), new UTF8Encoding(false));
        _controller.NotifyToast($"Журнал сохранён: {Path.GetFileName(file)}");
    }

    private void OnClearClick(object sender, RoutedEventArgs e)
    {
        _controller.Engine.ClearLogs();
        while (_pending.TryDequeue(out _)) { }
        _visibleLines.Clear();
    }
}
