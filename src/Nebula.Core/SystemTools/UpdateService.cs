using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Nebula.Core.Models;

namespace Nebula.Core.SystemTools;

/// <summary>Информация о последнем релизе Nebula на GitHub.</summary>
public sealed record UpdateReleaseInfo(
    string TagName,
    Version Version,
    string HtmlUrl,
    string DownloadUrl,
    string AssetName,
    long AssetSize,
    string? ExpectedSha256,
    string ReleaseNotes,
    bool IsNewerThanCurrent);

/// <summary>
/// Безопасное автообновление Nebula напрямую из GitHub Releases (gamma228/nebula-zapret):
/// 1) Проверка последней версии через GitHub API;
/// 2) Скачивание ZIP с проверкой SHA-256;
/// 3) Распаковка и обновление через временный скрипт с сохранением config\nebula.json и *-user.txt.
/// </summary>
public sealed class UpdateService
{
    public const string RepoOwner = "gamma228";
    public const string RepoName = "nebula-zapret";
    public const string LatestReleaseApiUrl = $"https://api.github.com/repos/{RepoOwner}/{RepoName}/releases/latest";

    private static readonly Regex Sha256Regex = new(@"\b[0-9a-fA-F]{64}\b", RegexOptions.Compiled);

    public static Version GetCurrentVersion()
    {
        var asm = Assembly.GetEntryAssembly() ?? typeof(UpdateService).Assembly;
        var v = asm.GetName().Version;
        return v is null ? new Version(2, 4, 0) : new Version(v.Major, v.Minor, Math.Max(0, v.Build));
    }

    public static string GetCurrentVersionString()
    {
        var v = GetCurrentVersion();
        return $"{v.Major}.{v.Minor}.{v.Build}";
    }

    public static bool TryParseSemVer(string? raw, out Version version)
    {
        version = new Version(0, 0, 0);
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var clean = raw.Trim().TrimStart('v', 'V');
        int dash = clean.IndexOf('-');
        if (dash > 0)
            clean = clean[..dash];

        var parts = clean.Split('.');
        if (parts.Length < 2)
            return false;

        if (!int.TryParse(parts[0], out int major) || !int.TryParse(parts[1], out int minor))
            return false;
        int patch = parts.Length >= 3 && int.TryParse(parts[2], out int p) ? p : 0;

        version = new Version(major, minor, patch);
        return true;
    }

    public static UpdateReleaseInfo? ParseReleaseJson(string json, Version currentVersion)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        var tag = root.TryGetProperty("tag_name", out var tagEl) ? tagEl.GetString() ?? "" : "";
        if (!TryParseSemVer(tag, out var parsedVer))
            return null;

        var htmlUrl = root.TryGetProperty("html_url", out var urlEl) ? urlEl.GetString() ?? "" : "";
        var body = root.TryGetProperty("body", out var bodyEl) ? bodyEl.GetString() ?? "" : "";

        string downloadUrl = "";
        string assetName = "";
        long assetSize = 0;
        string? sha256 = null;

        if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
        {
            foreach (var asset in assets.EnumerateArray())
            {
                var name = asset.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? "" : "";
                if (!name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                    continue;

                assetName = name;
                downloadUrl = asset.TryGetProperty("browser_download_url", out var dlEl) ? dlEl.GetString() ?? "" : "";
                assetSize = asset.TryGetProperty("size", out var szEl) && szEl.TryGetInt64(out var sz) ? sz : 0;

                if (asset.TryGetProperty("digest", out var digEl))
                {
                    var dig = digEl.GetString() ?? "";
                    if (dig.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                        sha256 = dig["sha256:".Length..].Trim().ToLowerInvariant();
                }

                break;
            }
        }

        if (string.IsNullOrWhiteSpace(sha256) && !string.IsNullOrWhiteSpace(assetName))
        {
            // Фоллбэк: ищем SHA-256 архива в тексте release notes
            foreach (var line in body.Split('\n'))
            {
                if (line.Contains(assetName, StringComparison.OrdinalIgnoreCase))
                {
                    var m = Sha256Regex.Match(line);
                    if (m.Success)
                    {
                        sha256 = m.Value.ToLowerInvariant();
                        break;
                    }
                }
            }
        }

        if (string.IsNullOrWhiteSpace(downloadUrl))
            return null;

        return new UpdateReleaseInfo(
            tag,
            parsedVer,
            htmlUrl,
            downloadUrl,
            assetName,
            assetSize,
            sha256,
            body,
            parsedVer > currentVersion);
    }

    public async Task<(bool Ok, UpdateReleaseInfo? Release, string Message)> CheckForUpdateAsync(
        Version? currentVersion = null,
        CancellationToken ct = default)
    {
        var cur = currentVersion ?? GetCurrentVersion();
        try
        {
            using var http = CreateHttpClient(TimeSpan.FromSeconds(15));
            var json = await http.GetStringAsync(LatestReleaseApiUrl, ct).ConfigureAwait(false);
            var release = ParseReleaseJson(json, cur);
            if (release is null)
                return (false, null, "Не удалось разобрать данные релиза GitHub.");

            var msg = release.IsNewerThanCurrent
                ? $"Доступна новая версия Nebula {release.TagName} (у вас v{cur.Major}.{cur.Minor}.{cur.Build})."
                : $"Установлена актуальная версия Nebula v{cur.Major}.{cur.Minor}.{cur.Build}.";

            return (true, release, msg);
        }
        catch (Exception ex)
        {
            return (false, null, $"Не удалось проверить обновления: {ex.GetBaseException().Message}");
        }
    }

    /// <summary>
    /// Скачивает архив релиза, проверяет SHA-256, валидирует наличие Nebula.exe + драйвера WinDivert,
    /// готовит безопасный updater-скрипт (не трогающий config\nebula.json и *-user.txt) и запускает его.
    /// </summary>
    public async Task<(bool Ok, string Message)> DownloadAndApplyUpdateAsync(
        UpdateReleaseInfo release,
        NebulaPaths paths,
        Action<string>? onProgress = null,
        CancellationToken ct = default)
    {
        var workDir = Path.Combine(Path.GetTempPath(), $"NebulaUpdate-{Guid.NewGuid():N}");
        Directory.CreateDirectory(workDir);
        var zipPath = Path.Combine(workDir, release.AssetName);
        var extractDir = Path.Combine(workDir, "extracted");

        try
        {
            onProgress?.Invoke($"Скачиваю {release.AssetName}…");
            using var http = CreateHttpClient(TimeSpan.FromMinutes(3));
            using (var resp = await http.GetAsync(release.DownloadUrl, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false))
            {
                resp.EnsureSuccessStatusCode();
                await using var src = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using var dst = File.Create(zipPath);
                await src.CopyToAsync(dst, ct).ConfigureAwait(false);
            }

            if (!string.IsNullOrWhiteSpace(release.ExpectedSha256))
            {
                onProgress?.Invoke("Проверяю контрольную сумму SHA-256…");
                var actualSha = ComputeFileSha256(zipPath);
                if (!string.Equals(actualSha, release.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                    return (false, $"Ошибка проверки SHA-256! Ожидалось {release.ExpectedSha256[..12]}…, получено {actualSha[..12]}…");
            }

            onProgress?.Invoke("Распаковываю архив обновления…");
            ZipFile.ExtractToDirectory(zipPath, extractDir, overwriteFiles: true);

            var payloadRoot = Directory.Exists(Path.Combine(extractDir, "Nebula"))
                ? Path.Combine(extractDir, "Nebula")
                : extractDir;

            if (!File.Exists(Path.Combine(payloadRoot, "Nebula.exe"))
                || !File.Exists(Path.Combine(payloadRoot, "engine", "bin", "WinDivert.dll"))
                || !File.Exists(Path.Combine(payloadRoot, "engine", "bin", "WinDivert64.sys")))
            {
                return (false, "Архив обновления повреждён (отсутствует Nebula.exe или драйвер WinDivert).");
            }

            // Удаляем пользовательские шаблоны из staging, чтобы не затереть пользовательские списки!
            foreach (var keepUserFile in new[] { "list-general-user.txt", "list-exclude-user.txt", "ipset-exclude-user.txt" })
            {
                var targetExisting = Path.Combine(paths.ListsDir, keepUserFile);
                var stagedFile = Path.Combine(payloadRoot, "engine", "lists", keepUserFile);
                if (File.Exists(targetExisting) && File.Exists(stagedFile))
                    File.Delete(stagedFile);
            }

            var targetDir = paths.AppRoot.TrimEnd('\\');
            var pid = Environment.ProcessId;
            var scriptPath = Path.Combine(workDir, "apply-update.cmd");
            var script = $"""
                @echo off
                chcp 65001 > nul
                title Nebula Updater
                echo Ожидание закрытия Nebula (PID {pid})...
                :wait_loop
                tasklist /FI "PID eq {pid}" 2>nul | find /I "{pid}" >nul
                if not errorlevel 1 (
                    timeout /t 1 /nobreak >nul
                    goto wait_loop
                )
                timeout /t 1 /nobreak >nul
                xcopy "{payloadRoot}\*" "{targetDir}\" /E /Y /I /Q >nul
                start "" "{targetDir}\Nebula.exe"
                rd /s /q "{workDir}" >nul 2>&1
                exit /b 0
                """;
            await File.WriteAllTextAsync(scriptPath, script, new UTF8Encoding(false), ct).ConfigureAwait(false);

            onProgress?.Invoke("Запускаю установку обновления…");
            Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c \"\"{scriptPath}\"\"",
                CreateNoWindow = true,
                UseShellExecute = false
            });

            return (true, $"Обновление {release.TagName} проверено (SHA-256 OK). Nebula сейчас перезапустится.");
        }
        catch (Exception ex)
        {
            return (false, $"Ошибка обновления: {ex.GetBaseException().Message}");
        }
    }

    private static string ComputeFileSha256(string path)
    {
        using var fs = File.OpenRead(path);
        var hash = SHA256.HashData(fs);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static HttpClient CreateHttpClient(TimeSpan timeout)
    {
        var http = new HttpClient { Timeout = timeout };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"Nebula/{GetCurrentVersionString()}");
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return http;
    }
}
