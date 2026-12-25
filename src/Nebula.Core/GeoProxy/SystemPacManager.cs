using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Nebula.Core.GeoProxy;

/// <summary>
/// Безопасно настраивает системный Windows PAC (AutoConfigURL) только для выбранных доменов (TikTok и др.)
/// и мгновенно уведомляет Chrome / Edge / Opera / Яндекс.Браузер через WinINet без перезапуска браузера.
/// При выключении или закрытии Nebula аккуратно восстанавливает предыдущее значение AutoConfigURL.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SystemPacManager
{
    private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string AutoConfigValueName = "AutoConfigURL";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;

    private readonly object _sync = new();
    private bool _isApplied;
    private string? _appliedUrl;
    private string? _previousAutoConfigUrl;

    public bool IsApplied => _isApplied;

    public (bool Ok, string Message) EnablePac(string pacUrl)
    {
        lock (_sync)
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true);
                if (key is null)
                    return (false, "Не удалось открыть ветку реестра Internet Settings.");

                var current = key.GetValue(AutoConfigValueName) as string;
                if (!_isApplied)
                {
                    // Сохраняем исходный AutoConfigURL пользователя (если он не был от предыдущего запуска Nebula)
                    _previousAutoConfigUrl = IsNebulaPacUrl(current) ? null : current;
                }

                key.SetValue(AutoConfigValueName, pacUrl, RegistryValueKind.String);
                NotifyWinInetSettingsChanged();

                _appliedUrl = pacUrl;
                _isApplied = true;
                return (true, $"Системный PAC активирован ({pacUrl}).");
            }
            catch (Exception ex)
            {
                return (false, $"Ошибка включения системного PAC: {ex.GetBaseException().Message}");
            }
        }
    }

    public (bool Ok, string Message) RestorePac()
    {
        lock (_sync)
        {
            if (!_isApplied)
                return (true, "Системный PAC не был активен.");

            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true);
                if (key is not null)
                {
                    var current = key.GetValue(AutoConfigValueName) as string;
                    // Меняем реестр только если там всё ещё стоит наш PAC (не перетираем чужие настройки!)
                    if (string.Equals(current, _appliedUrl, StringComparison.OrdinalIgnoreCase) || IsNebulaPacUrl(current))
                    {
                        if (!string.IsNullOrEmpty(_previousAutoConfigUrl))
                            key.SetValue(AutoConfigValueName, _previousAutoConfigUrl, RegistryValueKind.String);
                        else
                            key.DeleteValue(AutoConfigValueName, throwOnMissingValue: false);

                        NotifyWinInetSettingsChanged();
                    }
                }

                _isApplied = false;
                _appliedUrl = null;
                _previousAutoConfigUrl = null;
                return (true, "Системный PAC восстановлен.");
            }
            catch (Exception ex)
            {
                _isApplied = false;
                return (false, $"Ошибка восстановления PAC: {ex.GetBaseException().Message}");
            }
        }
    }

    /// <summary>Генерирует чистый PAC-скрипт, направляющий ТОЛЬКО выбранные домены через локальный прокси (остальное DIRECT).</summary>
    public static string BuildPacScript(int localPort, IReadOnlyList<string> domains)
    {
        var sb = new System.Text.StringBuilder(1024);
        sb.AppendLine("// Nebula Geo-Unblock Split-Tunnel PAC (Games, Discord, YouTube & Banks stay DIRECT)");
        sb.AppendLine("function FindProxyForURL(url, host) {");
        sb.AppendLine("  if (!host) return \"DIRECT\";");
        sb.AppendLine("  host = host.toLowerCase();");
        sb.AppendLine("  if (isPlainHostName(host) || host === \"localhost\" || host === \"127.0.0.1\") return \"DIRECT\";");

        if (domains.Count > 0)
        {
            sb.Append("  var targets = [");
            for (int i = 0; i < domains.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append('"').Append(domains[i].Replace("\"", "").Replace("\\", "")).Append('"');
            }
            sb.AppendLine("];");
            sb.AppendLine("  for (var i = 0; i < targets.length; i++) {");
            sb.AppendLine("    var d = targets[i];");
            sb.AppendLine("    if (host === d || (host.length > d.length && host.slice(-d.length - 1) === \".\" + d)) {");
            sb.AppendLine($"      return \"PROXY 127.0.0.1:{localPort}; DIRECT\";");
            sb.AppendLine("    }");
            sb.AppendLine("  }");
        }

        sb.AppendLine("  return \"DIRECT\";");
        sb.AppendLine("}");
        return sb.ToString();
    }

    private static bool IsNebulaPacUrl(string? url) =>
        !string.IsNullOrWhiteSpace(url)
        && url.StartsWith("http://127.0.0.1:", StringComparison.OrdinalIgnoreCase)
        && url.Contains("/nebula-geo.pac", StringComparison.OrdinalIgnoreCase);

    private static void NotifyWinInetSettingsChanged()
    {
        try
        {
            InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
        }
        catch { }
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
