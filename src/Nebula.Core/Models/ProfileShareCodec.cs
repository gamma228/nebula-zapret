using System.IO.Compression;
using System.Text;
using System.Text.Json;

namespace Nebula.Core.Models;

/// <summary>Безопасный снимок настроек Nebula для обмена одной строкой (NEBULA1:...) без личного TG Secret.</summary>
public sealed class SharedNebulaProfile
{
    public LaunchMode LaunchMode { get; set; } = LaunchMode.SmartOrchestrator;
    public string ActiveScenarioId { get; set; } = "universal";
    public string SelectedStrategyId { get; set; } = "nebula-universal-v14";
    public GameFilterMode GameFilterMode { get; set; } = GameFilterMode.All;
    public string GameFilterTcpPorts { get; set; } = "1024-65535";
    public string GameFilterUdpPorts { get; set; } = "1024-65535";
    public YoutubeWsMode YoutubeWsMode { get; set; } = YoutubeWsMode.WsDisorder;
    public IpSetMode IpSetMode { get; set; } = IpSetMode.Loaded;
    public List<string> EnabledServicePacks { get; set; } = ["youtube", "discord", "cloudflare", "games", "social"];
    public OrchestratorSettings Orchestrator { get; set; } = new();
    public BypassTuningSettings Tuning { get; set; } = new();
    public string CustomBypassDomains { get; set; } = string.Empty;
}

/// <summary>Кодирует и декодирует настройки Nebula в компактный код NEBULA1:... (GZip + Base64Url).</summary>
public static class ProfileShareCodec
{
    public const string Prefix = "NEBULA1:";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public static string Encode(NebulaSettings settings, string customBypassDomains = "")
    {
        var profile = new SharedNebulaProfile
        {
            LaunchMode = settings.LaunchMode,
            ActiveScenarioId = settings.ActiveScenarioId,
            SelectedStrategyId = settings.SelectedStrategyId,
            GameFilterMode = settings.GameFilterMode,
            GameFilterTcpPorts = settings.GameFilterTcpPorts,
            GameFilterUdpPorts = settings.GameFilterUdpPorts,
            YoutubeWsMode = settings.YoutubeWsMode,
            IpSetMode = settings.IpSetMode,
            EnabledServicePacks = [.. settings.EnabledServicePacks],
            Orchestrator = settings.Orchestrator,
            Tuning = settings.Tuning,
            CustomBypassDomains = customBypassDomains ?? string.Empty
        };

        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(profile, JsonOptions);
        using var ms = new MemoryStream();
        using (var gzip = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            gzip.Write(jsonBytes);

        var b64 = Convert.ToBase64String(ms.ToArray())
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

        return Prefix + b64;
    }

    public static bool TryDecode(string? code, out SharedNebulaProfile? profile, out string error)
    {
        profile = null;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(code))
        {
            error = "Вставьте код профиля NEBULA1:...";
            return false;
        }

        var trimmed = code.Trim();
        if (!trimmed.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            error = "Код должен начинаться с NEBULA1:";
            return false;
        }

        try
        {
            var payload = trimmed[Prefix.Length..]
                .Replace('-', '+')
                .Replace('_', '/');
            int pad = (4 - payload.Length % 4) % 4;
            if (pad > 0)
                payload += new string('=', pad);

            var compressed = Convert.FromBase64String(payload);
            using var input = new MemoryStream(compressed);
            using var gzip = new GZipStream(input, CompressionMode.Decompress);
            using var output = new MemoryStream();
            gzip.CopyTo(output);

            var decoded = JsonSerializer.Deserialize<SharedNebulaProfile>(output.ToArray(), JsonOptions);
            if (decoded is null)
            {
                error = "Профиль пуст или повреждён.";
                return false;
            }

            decoded.Orchestrator ??= new OrchestratorSettings();
            decoded.Tuning ??= new BypassTuningSettings();
            decoded.EnabledServicePacks ??= ["youtube", "discord", "cloudflare", "games", "social"];
            profile = decoded;
            return true;
        }
        catch (Exception ex)
        {
            error = $"Не удалось прочитать код профиля: {ex.GetBaseException().Message}";
            return false;
        }
    }
}
