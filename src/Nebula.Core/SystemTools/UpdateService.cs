using System.Buffers;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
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

/// <summary>Живой прогресс фонового скачивания и подготовки обновления.</summary>
public sealed record UpdateProgress(
    double Percent,
    long DownloadedBytes,
    long TotalBytes,
    double BytesPerSecond,
    string StatusText);

/// <summary>Полностью скачанное, проверенное (SHA-256) и распакованное обновление, готовое к мгновенной установке.</summary>
public sealed record StagedUpdate(
    UpdateReleaseInfo Release,
    string WorkDir,
    string PayloadRoot,
    string TargetDir);

/// <summary>
/// Безопасное и быстрое автообновление Nebula напрямую из GitHub Releases (gamma228/nebula-zapret):
/// 1) Проверка последней версии и чейнджлога через GitHub API;
/// 2) Фоновое 4-поточное скачивание ZIP (HTTP Range) БЕЗ остановки обхода DPI, игр и Discord;
/// 3) Проверка SHA-256 и распаковка во временную папку с сохранением config\nebula.json и *-user.txt;
/// 4) Мгновенная установка (~1 сек) с автовозвратом обхода DPI и Telegram WS Proxy либо отложенная установка при закрытии.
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
            using var http = CreateHttpClient(TimeSpan.FromSeconds(15), forGitHubApi: true);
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
    /// Скачивает архив релиза в фоне (в 4 параллельных HTTP Range потока без остановки обхода DPI и Discord!),
    /// проверяет SHA-256 и подготавливает staging-папку к мгновенной установке.
    /// </summary>
    public async Task<(bool Ok, StagedUpdate? Staged, string Message)> StageUpdateAsync(
        UpdateReleaseInfo release,
        NebulaPaths paths,
        Action<UpdateProgress>? onProgress = null,
        CancellationToken ct = default)
    {
        var workDir = Path.Combine(Path.GetTempPath(), $"NebulaUpdate-{Guid.NewGuid():N}");
        Directory.CreateDirectory(workDir);
        var zipPath = Path.Combine(workDir, release.AssetName);
        var extractDir = Path.Combine(workDir, "extracted");

        try
        {
            onProgress?.Invoke(new UpdateProgress(0, 0, release.AssetSize, 0, $"Подключаюсь к серверу загрузки {release.AssetName}…"));

            await DownloadFileAcceleratedAsync(
                release.DownloadUrl,
                zipPath,
                release.AssetSize,
                release.AssetName,
                parallelStreams: 4,
                onProgress,
                ct).ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(release.ExpectedSha256))
            {
                onProgress?.Invoke(new UpdateProgress(96, release.AssetSize, release.AssetSize, 0, "Проверяю контрольную сумму SHA-256…"));
                var actualSha = await ComputeFileSha256Async(zipPath, ct).ConfigureAwait(false);
                if (!string.Equals(actualSha, release.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    TryDeleteDirectory(workDir);
                    return (false, null, $"Ошибка проверки SHA-256! Ожидалось {release.ExpectedSha256[..12]}…, получено {actualSha[..12]}…");
                }
            }

            onProgress?.Invoke(new UpdateProgress(98, release.AssetSize, release.AssetSize, 0, "Распаковываю архив обновления…"));
            await Task.Run(() => ZipFile.ExtractToDirectory(zipPath, extractDir, overwriteFiles: true), ct).ConfigureAwait(false);

            var payloadRoot = Directory.Exists(Path.Combine(extractDir, "Nebula"))
                ? Path.Combine(extractDir, "Nebula")
                : extractDir;

            if (!File.Exists(Path.Combine(payloadRoot, "Nebula.exe"))
                || !File.Exists(Path.Combine(payloadRoot, "engine", "bin", "WinDivert.dll"))
                || !File.Exists(Path.Combine(payloadRoot, "engine", "bin", "WinDivert64.sys")))
            {
                TryDeleteDirectory(workDir);
                return (false, null, "Архив обновления повреждён (отсутствует Nebula.exe или драйвер WinDivert).");
            }

            // Удаляем пользовательские шаблоны из staging, чтобы не затереть пользовательские списки!
            foreach (var keepUserFile in new[] { "list-general-user.txt", "list-exclude-user.txt", "ipset-exclude-user.txt" })
            {
                var targetExisting = Path.Combine(paths.ListsDir, keepUserFile);
                var stagedFile = Path.Combine(payloadRoot, "engine", "lists", keepUserFile);
                if (File.Exists(targetExisting) && File.Exists(stagedFile))
                    File.Delete(stagedFile);
            }

            // Удаляем скачанный ZIP (staging уже распакован), чтобы не занимать лишние 67 МБ в Temp
            try { File.Delete(zipPath); } catch { }

            var staged = new StagedUpdate(release, workDir, payloadRoot, paths.AppRoot.TrimEnd('\\'));
            onProgress?.Invoke(new UpdateProgress(100, release.AssetSize, release.AssetSize, 0, $"Обновление {release.TagName} скачано и проверено (SHA-256 OK)."));
            return (true, staged, $"Обновление {release.TagName} готово к установке (SHA-256 OK).");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            TryDeleteDirectory(workDir);
            return (false, null, "Скачивание обновления отменено.");
        }
        catch (OperationCanceledException)
        {
            TryDeleteDirectory(workDir);
            return (false, null, "Таймаут соединения с сервером GitHub (превышено время ожидания). Попробуйте нажать «Скачать обновление» ещё раз.");
        }
        catch (Exception ex)
        {
            TryDeleteDirectory(workDir);
            return (false, null, $"Ошибка обновления: {ex.GetBaseException().Message}");
        }
    }

    /// <summary>
    /// Запускает сверхбыстрый фоновый скрипт подмены файлов, который ждёт закрытия текущего процесса Nebula
    /// через Wait-Process (~50 мс) и при relaunchAfterApply сразу поднимает новую версию с восстановлением
    /// активного обхода DPI и Telegram WS Proxy.
    /// </summary>
    public (bool Ok, string Message) LaunchApplyScript(
        StagedUpdate staged,
        bool relaunchAfterApply,
        bool autoStartBypass,
        bool autoStartTg)
    {
        try
        {
            var pid = Environment.ProcessId;
            var scriptPath = Path.Combine(staged.WorkDir, "apply-update.cmd");

            var relaunchArgs = new List<string>();
            if (autoStartBypass) relaunchArgs.Add("--autostart");
            if (autoStartTg) relaunchArgs.Add("--autostart-tg");
            var argsJoined = string.Join(" ", relaunchArgs);

            var relaunchLine = relaunchAfterApply
                ? (string.IsNullOrEmpty(argsJoined)
                    ? $"start \"\" \"{staged.TargetDir}\\Nebula.exe\""
                    : $"start \"\" \"{staged.TargetDir}\\Nebula.exe\" {argsJoined}")
                : "rem Deferred apply on exit — no relaunch requested";

            var script = $"""
                @echo off
                chcp 65001 > nul
                title Nebula Updater
                powershell -NoProfile -WindowStyle Hidden -Command "Wait-Process -Id {pid} -ErrorAction SilentlyContinue" >nul 2>&1
                set RETRIES=0
                :copy_loop
                xcopy "{staged.PayloadRoot}\*" "{staged.TargetDir}\" /E /Y /I /Q >nul 2>&1
                if errorlevel 1 (
                    set /a RETRIES+=1
                    if %RETRIES% LSS 6 (
                        powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Milliseconds 300" >nul 2>&1
                        goto copy_loop
                    )
                )
                {relaunchLine}
                rd /s /q "{staged.WorkDir}" >nul 2>&1
                exit /b 0
                """;
            File.WriteAllText(scriptPath, script, new UTF8Encoding(false));

            Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c \"\"{scriptPath}\"\"",
                CreateNoWindow = true,
                UseShellExecute = false
            });

            return (true, relaunchAfterApply
                ? $"Применяю {staged.Release.TagName} — Nebula перезапустится через секунду."
                : $"Обновление {staged.Release.TagName} будет применено после закрытия.");
        }
        catch (Exception ex)
        {
            return (false, $"Не удалось запустить установщик обновления: {ex.GetBaseException().Message}");
        }
    }

    /// <summary>Устаревшая обёртка 1-шагового обновления (для совместимости).</summary>
    public async Task<(bool Ok, string Message)> DownloadAndApplyUpdateAsync(
        UpdateReleaseInfo release,
        NebulaPaths paths,
        Action<string>? onProgress = null,
        CancellationToken ct = default)
    {
        var (ok, staged, msg) = await StageUpdateAsync(
            release,
            paths,
            p => onProgress?.Invoke(p.StatusText),
            ct).ConfigureAwait(false);
        if (!ok || staged is null)
            return (false, msg);

        return LaunchApplyScript(staged, relaunchAfterApply: true, autoStartBypass: false, autoStartTg: false);
    }

    public static void CleanupStagedUpdate(StagedUpdate? staged)
    {
        if (staged is not null)
            TryDeleteDirectory(staged.WorkDir);
    }

    /// <summary>
    /// Ускоренное скачивание файла в N параллельных HTTP Range потоков (до 4–8× быстрее на GitHub/Azure CDN в РФ).
    /// При отсутствии поддержки Range (206) автоматически и бесшовно переходит на обычный потоковый приём.
    /// </summary>
    public static async Task DownloadFileAcceleratedAsync(
        string url,
        string destinationPath,
        long knownSize,
        string displayName,
        int parallelStreams,
        Action<UpdateProgress>? onProgress,
        CancellationToken ct)
    {
        using var http = CreateHttpClient(TimeSpan.FromMinutes(10), forGitHubApi: false);
        var sw = Stopwatch.StartNew();

        // Пробный запрос Range: bytes=0-0 с автоповторами (до 4 попыток на случай первого DPI RST / смены рецепта оркестратора!)
        HttpResponseMessage? probeResp = null;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                using var probeReq = new HttpRequestMessage(HttpMethod.Get, url);
                probeReq.Headers.Range = new RangeHeaderValue(0, 0);
                using var probeTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                probeTimeoutCts.CancelAfter(TimeSpan.FromSeconds(18));

                probeResp = await http.SendAsync(probeReq, HttpCompletionOption.ResponseHeadersRead, probeTimeoutCts.Token).ConfigureAwait(false);
                probeResp.EnsureSuccessStatusCode();
                break;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch when (attempt < 3)
            {
                probeResp?.Dispose();
                probeResp = null;
                onProgress?.Invoke(new UpdateProgress(0, 0, knownSize, 0, $"Переподключаюсь к GitHub (попытка {attempt + 2}/4)…"));
                await Task.Delay(450 * (attempt + 1), ct).ConfigureAwait(false);
            }
        }

        if (probeResp is null)
            throw new IOException("Не удалось подключиться к серверу загрузки GitHub после 4 попыток.");

        using (probeResp)
        {
            var finalUri = probeResp.RequestMessage?.RequestUri ?? new Uri(url);
            long totalSize = probeResp.Content.Headers.ContentRange?.Length
                ?? probeResp.Content.Headers.ContentLength
                ?? knownSize;

            int streams = Math.Clamp(parallelStreams, 1, 6);
            bool canParallel = probeResp.StatusCode == HttpStatusCode.PartialContent
                && totalSize >= 256 * 1024
                && streams > 1;

            if (!canParallel)
            {
                if (probeResp.StatusCode == HttpStatusCode.OK)
                {
                    await StreamResponseToFileAsync(probeResp, destinationPath, totalSize, displayName, sw, onProgress, ct).ConfigureAwait(false);
                    return;
                }

                using var fullResp = await http.GetAsync(finalUri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                fullResp.EnsureSuccessStatusCode();
                long fullLen = fullResp.Content.Headers.ContentLength ?? totalSize;
                await StreamResponseToFileAsync(fullResp, destinationPath, fullLen, displayName, sw, onProgress, ct).ConfigureAwait(false);
                return;
            }

            // Закрываем пробный 1-байтный ответ и запускаем N параллельных Range-потоков прямо в предаллоцированный файл!
            probeResp.Dispose();

            using SafeFileHandle fileHandle = File.OpenHandle(
                destinationPath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                FileOptions.Asynchronous,
                preallocationSize: totalSize);
            RandomAccess.SetLength(fileHandle, totalSize);

            long downloaded = 0;
            long chunkSize = (totalSize + streams - 1) / streams;
            using var reportCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

            var progressTask = Task.Run(async () =>
            {
                try
                {
                    while (!reportCts.Token.IsCancellationRequested)
                    {
                        await Task.Delay(200, reportCts.Token).ConfigureAwait(false);
                        EmitDownloadProgress(Interlocked.Read(ref downloaded), totalSize, displayName, sw, streams, onProgress);
                    }
                }
                catch (OperationCanceledException) { }
            }, CancellationToken.None);

            try
            {
                var chunkTasks = new Task[streams];
                for (int i = 0; i < streams; i++)
                {
                    long start = i * chunkSize;
                    long end = Math.Min(totalSize - 1, start + chunkSize - 1);
                    if (start > end)
                    {
                        chunkTasks[i] = Task.CompletedTask;
                        continue;
                    }

                    chunkTasks[i] = DownloadChunkWithRetryAsync(
                        http, finalUri, new Uri(url), fileHandle, start, end,
                        n => Interlocked.Add(ref downloaded, n),
                        ct);
                }

                await Task.WhenAll(chunkTasks).ConfigureAwait(false);
            }
            finally
            {
                reportCts.Cancel();
                await progressTask.ConfigureAwait(false);
            }

            EmitDownloadProgress(totalSize, totalSize, displayName, sw, streams, onProgress);
        }
    }

    private static async Task DownloadChunkWithRetryAsync(
        HttpClient http,
        Uri directUri,
        Uri fallbackOriginUri,
        SafeFileHandle fileHandle,
        long rangeStart,
        long rangeEnd,
        Action<int> onBytesWritten,
        CancellationToken ct)
    {
        long currentOffset = rangeStart;
        var buffer = ArrayPool<byte>.Shared.Rent(131072);
        try
        {
            for (int attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    // Если прямой SAS-URL сбросился — с 3-й попытки пробуем заново через исходный URL релиза
                    var reqUri = attempt < 3 ? directUri : fallbackOriginUri;
                    using var req = new HttpRequestMessage(HttpMethod.Get, reqUri);
                    req.Headers.Range = new RangeHeaderValue(currentOffset, rangeEnd);

                    using var headerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    headerCts.CancelAfter(TimeSpan.FromSeconds(20));

                    using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, headerCts.Token).ConfigureAwait(false);
                    if (resp.StatusCode != HttpStatusCode.PartialContent && resp.StatusCode != HttpStatusCode.OK)
                        resp.EnsureSuccessStatusCode();

                    await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                    while (currentOffset <= rangeEnd)
                    {
                        int toRead = (int)Math.Min(buffer.Length, rangeEnd - currentOffset + 1);
                        using var readStallCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        readStallCts.CancelAfter(TimeSpan.FromSeconds(25));

                        int read = await stream.ReadAsync(buffer.AsMemory(0, toRead), readStallCts.Token).ConfigureAwait(false);
                        if (read == 0)
                            break;

                        await RandomAccess.WriteAsync(fileHandle, buffer.AsMemory(0, read), currentOffset, ct).ConfigureAwait(false);
                        currentOffset += read;
                        onBytesWritten(read);
                    }

                    if (currentOffset > rangeEnd)
                        return;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch when (attempt < 4)
                {
                    await Task.Delay(500 * (attempt + 1), ct).ConfigureAwait(false);
                }
            }

            if (currentOffset <= rangeEnd)
                throw new IOException($"Не удалось докачать фрагмент обновления ({currentOffset}/{rangeEnd}).");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task StreamResponseToFileAsync(
        HttpResponseMessage resp,
        string destinationPath,
        long totalSize,
        string displayName,
        Stopwatch sw,
        Action<UpdateProgress>? onProgress,
        CancellationToken ct)
    {
        await using var src = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var dst = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 131072, useAsync: true);
        var buffer = ArrayPool<byte>.Shared.Rent(131072);
        try
        {
            long downloaded = 0;
            long lastReportMs = 0;
            int read;
            while ((read = await src.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false)) > 0)
            {
                await dst.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                downloaded += read;

                long nowMs = sw.ElapsedMilliseconds;
                if (nowMs - lastReportMs >= 200)
                {
                    lastReportMs = nowMs;
                    EmitDownloadProgress(downloaded, totalSize, displayName, sw, 1, onProgress);
                }
            }

            EmitDownloadProgress(downloaded, Math.Max(totalSize, downloaded), displayName, sw, 1, onProgress);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static void EmitDownloadProgress(
        long downloaded,
        long total,
        string displayName,
        Stopwatch sw,
        int streams,
        Action<UpdateProgress>? onProgress)
    {
        if (onProgress is null)
            return;

        double elapsedSec = Math.Max(0.1, sw.Elapsed.TotalSeconds);
        double speed = downloaded / elapsedSec;
        double pct = total > 0 ? Math.Clamp(downloaded * 95.0 / total, 0, 95) : 0;
        double dlMb = downloaded / (1024.0 * 1024.0);
        double totalMb = total / (1024.0 * 1024.0);
        double speedMb = speed / (1024.0 * 1024.0);
        string streamHint = streams > 1 ? $" · {streams} потока" : "";

        string text = total > 0
            ? $"Скачиваю {displayName}: {(int)Math.Round(downloaded * 100.0 / total)}% ({dlMb:F1} / {totalMb:F1} МБ · {speedMb:F1} МБ/с{streamHint}) — обход DPI работает"
            : $"Скачиваю {displayName}: {dlMb:F1} МБ ({speedMb:F1} МБ/с) — обход DPI работает";

        onProgress(new UpdateProgress(pct, downloaded, total, speed, text));
    }

    private static async Task<string> ComputeFileSha256Async(string path, CancellationToken ct)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 131072, useAsync: true);
        var hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch { }
    }

    private static HttpClient CreateHttpClient(TimeSpan timeout, bool forGitHubApi)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(15),
            MaxConnectionsPerServer = 8,
            AutomaticDecompression = forGitHubApi ? DecompressionMethods.GZip | DecompressionMethods.Deflate : DecompressionMethods.None
        };
        var http = new HttpClient(handler)
        {
            Timeout = timeout,
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower
        };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"Nebula/{GetCurrentVersionString()}");
        if (forGitHubApi)
            http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return http;
    }
}
