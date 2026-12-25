using System.Threading;
using System.Windows;
using Nebula.App.Theme;
using Nebula.Core.Models;
using Nebula.Core.SystemTools;

namespace Nebula.App;

public partial class App : System.Windows.Application
{
    private Mutex? _singleInstanceMutex;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        bool noElevate = e.Args.Any(a => a.Equals("--no-elevate", StringComparison.OrdinalIgnoreCase));
        bool minimized = e.Args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));
        bool autoStartBypass = e.Args.Any(a => a.Equals("--autostart", StringComparison.OrdinalIgnoreCase));
        bool autoStartTg = e.Args.Any(a => a.Equals("--autostart-tg", StringComparison.OrdinalIgnoreCase));
        string? screenshotPath = GetArgValue(e.Args, "--screenshot");
        string? initialPage = GetArgValue(e.Args, "--page");

        // Если запущено обычным кликом без прав администратора — предлагаем/делаем UAC-повышение один раз.
        // При отказе пользователя (или при --no-elevate) продолжаем в обычном окне с понятным баннером.
        if (!noElevate && string.IsNullOrEmpty(screenshotPath) && !SystemToolsService.IsAdministrator())
        {
            if (SystemToolsService.TryRelaunchElevated(e.Args))
            {
                Shutdown(0);
                return;
            }
        }

        // Единственный экземпляр (кроме режима скриншота)
        if (string.IsNullOrEmpty(screenshotPath))
        {
            _singleInstanceMutex = new Mutex(initiallyOwned: true, "Global\\NebulaDPI_SingleInstance_v1", out bool createdNew);
            if (!createdNew)
            {
                System.Windows.MessageBox.Show(
                    "Nebula уже запущена (проверьте значок в системном трее).",
                    "Nebula",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
                Shutdown(0);
                return;
            }
        }

        var paths = NebulaPaths.Detect();
        paths.EnsureDirectories();
        var store = new SettingsStore(paths.SettingsPath);
        var settings = store.Load();
        ThemeManager.Apply(Resources, settings.Theme);

        var mainWindow = new MainWindow(paths, store, settings, autoStartBypass, autoStartTg, minimized, screenshotPath, initialPage);
        MainWindow = mainWindow;

        if (!minimized && !settings.StartMinimized)
        {
            mainWindow.Show();
        }
        else if (!string.IsNullOrEmpty(screenshotPath))
        {
            mainWindow.Show();
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _singleInstanceMutex?.ReleaseMutex(); } catch { }
        _singleInstanceMutex?.Dispose();
        base.OnExit(e);
    }

    private static string? GetArgValue(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }

        return null;
    }
}
