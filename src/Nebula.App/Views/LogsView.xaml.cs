using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using Nebula.Core.Engine;

namespace Nebula.App.Views;

public partial class LogsView : System.Windows.Controls.UserControl
{
    private readonly AppStateController _controller;

    public LogsView(AppStateController controller)
    {
        InitializeComponent();
        _controller = controller;
        _controller.Engine.LogAdded += OnLogAdded;
        RebuildLogText();
    }

    private void OnLogAdded(LogEntry entry)
    {
        Dispatcher.Invoke(() =>
        {
            if (!MatchesFilter(entry))
                return;

            LogTextBox.AppendText(FormatEntry(entry) + Environment.NewLine);
            LogTextBox.ScrollToEnd();
        });
    }

    private void RebuildLogText()
    {
        var sb = new StringBuilder();
        foreach (var entry in _controller.Engine.GetLogs())
        {
            if (MatchesFilter(entry))
                sb.AppendLine(FormatEntry(entry));
        }

        LogTextBox.Text = sb.ToString();
        LogTextBox.ScrollToEnd();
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

    private void OnFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded)
            RebuildLogText();
    }

    private void OnSearchChanged(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded)
            RebuildLogText();
    }

    private void OnCopyClick(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrEmpty(LogTextBox.Text))
        {
            System.Windows.Clipboard.SetText(LogTextBox.Text);
            _controller.NotifyToast("Журнал скопирован в буфер обмена.");
        }
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(_controller.Paths.LogsDir);
        var file = Path.Combine(_controller.Paths.LogsDir, $"nebula-{DateTime.Now:yyyyMMdd-HHmmss}.log");
        File.WriteAllText(file, LogTextBox.Text, new UTF8Encoding(false));
        _controller.NotifyToast($"Журнал сохранён: {Path.GetFileName(file)}");
    }

    private void OnClearClick(object sender, RoutedEventArgs e)
    {
        _controller.Engine.ClearLogs();
        LogTextBox.Clear();
    }
}
