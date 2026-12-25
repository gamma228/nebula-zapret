using System.Text.Json.Serialization;

namespace Nebula.Core.GeoProxy;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum GeoProxyState
{
    Stopped,
    Searching,
    Running,
    Faulted
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum UpstreamProxyScheme
{
    Socks5,
    Http,
    Https
}

/// <summary>Описание одного зарубежного узла выхода для точечного гео-обхода.</summary>
public sealed record GeoProxyEndpoint(
    UpstreamProxyScheme Scheme,
    string Host,
    int Port,
    string? Username = null,
    string? Password = null,
    string Country = "EU",
    bool IsCustom = false,
    int LatencyMs = 0,
    bool IsAlive = true)
{
    public string DisplayAddress => $"{Scheme.ToString().ToLowerInvariant()}://{Host}:{Port}";

    public string DisplayLabel => LatencyMs > 0
        ? $"[{Country}] {Scheme.ToString().ToUpperInvariant()} {Host}:{Port} ({LatencyMs} мс)"
        : $"[{Country}] {Scheme.ToString().ToUpperInvariant()} {Host}:{Port}";

    public string Key => $"{Scheme}:{Host}:{Port}";

    /// <summary>Парсит строку вида socks5://[user:pass@]host:port, http://host:port или host:port.</summary>
    public static bool TryParse(string? raw, out GeoProxyEndpoint? endpoint, UpstreamProxyScheme defaultScheme = UpstreamProxyScheme.Socks5, string country = "CUSTOM", bool isCustom = true)
    {
        endpoint = null;
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var s = raw.Trim();
        if (s.StartsWith('#') || s.StartsWith("//", StringComparison.Ordinal))
            return false;

        var scheme = defaultScheme;
        int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx > 0)
        {
            var proto = s[..schemeIdx].Trim().ToLowerInvariant();
            scheme = proto switch
            {
                "socks5" or "socks5h" or "socks" => UpstreamProxyScheme.Socks5,
                "https" => UpstreamProxyScheme.Https,
                "http" => UpstreamProxyScheme.Http,
                _ => defaultScheme
            };
            if (proto is not ("socks5" or "socks5h" or "socks" or "http" or "https"))
                return false;

            s = s[(schemeIdx + 3)..];
        }

        // Убираем хвостовой путь или комментарий после пробела
        int slash = s.IndexOfAny(['/', ' ', '\t']);
        if (slash > 0)
            s = s[..slash];

        string? user = null;
        string? pass = null;
        int at = s.LastIndexOf('@');
        if (at > 0)
        {
            var creds = s[..at];
            s = s[(at + 1)..];
            int colon = creds.IndexOf(':');
            if (colon >= 0)
            {
                user = Uri.UnescapeDataString(creds[..colon]);
                pass = Uri.UnescapeDataString(creds[(colon + 1)..]);
            }
            else
            {
                user = Uri.UnescapeDataString(creds);
            }
        }

        int portColon = s.LastIndexOf(':');
        if (portColon <= 0 || portColon >= s.Length - 1)
            return false;

        var host = s[..portColon].Trim().Trim('[', ']');
        if (string.IsNullOrWhiteSpace(host) || host.Any(char.IsWhiteSpace))
            return false;

        if (!int.TryParse(s[(portColon + 1)..], out int port) || port < 1 || port > 65535)
            return false;

        endpoint = new GeoProxyEndpoint(scheme, host, port, user, pass, country, isCustom);
        return true;
    }
}

/// <summary>Набор доменов одного гео-заблокированного сервиса для Split-Tunnel PAC.</summary>
public sealed record GeoServicePack(
    string Id,
    string Name,
    string Description,
    IReadOnlyList<string> Domains);

/// <summary>Встроенные наборы доменов для точечного гео-обхода (игры, Discord и банки всегда идут DIRECT).</summary>
public static class GeoServicePacks
{
    public static IReadOnlyList<string> TikTokCoreApiDomains { get; } =
    [
        "tiktok.com",
        "tiktokv.com",
        "tiktokv.eu",
        "tiktokv.us",
        "tiktokw.eu",
        "tiktokw.us",
        "musical.ly",
        "sgsnssdk.com",
        "isnssdk.com",
        "byteoversea.com",
        "bytedance.com"
    ];

    public static IReadOnlyList<string> TikTokMediaCdnDomains { get; } =
    [
        "tiktokcdn.com",
        "tiktokcdn-eu.com",
        "tiktokcdn-us.com",
        "tiktokcdn-in.com",
        "ttwstatic.com",
        "ttlivecdn.com",
        "ibytedtos.com",
        "ibyteimg.com",
        "muscdn.com",
        "bytefcdn-oversea.com",
        "bytefcdn-ttpeu.com"
    ];

    public static IReadOnlyList<GeoServicePack> All { get; } =
    [
        new(
            "tiktok",
            "TikTok (Новые видео и рекомендации)",
            "Основной сайт, лента рекомендаций FYP, авторизация, лайки, комментарии и видео CDN",
            [.. TikTokCoreApiDomains, .. TikTokMediaCdnDomains]),
        new(
            "openai",
            "ChatGPT / OpenAI / Claude",
            "Доступ к ChatGPT, Claude и API нейросетей с гео-ограничением для РФ",
            ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "auth0.openai.com", "claude.ai", "anthropic.com"]),
        new(
            "spotify",
            "Spotify",
            "Веб-плеер, авторизация и рекомендации Spotify без VPN на весь ПК",
            ["spotify.com", "scdn.co", "spotifycdn.com", "spclient.wg.spotify.com"]),
        new(
            "ai_other",
            "Gemini / Copilot / Canva",
            "Google Gemini, Microsoft Copilot, Canva и другие сервисы с проверкой региона",
            ["gemini.google.com", "aistudio.google.com", "copilot.microsoft.com", "canva.com", "grok.com", "x.ai"])
    ];

    public static IReadOnlyList<string> ResolveActiveDomains(GeoProxySettings settings)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var pack in All)
        {
            if (!settings.EnabledGeoPacks.Contains(pack.Id, StringComparer.OrdinalIgnoreCase))
                continue;

            if (pack.Id == "tiktok" && settings.TikTokTurboDirectVideo)
            {
                foreach (var d in TikTokCoreApiDomains)
                    set.Add(d);
            }
            else
            {
                foreach (var d in pack.Domains)
                    set.Add(d);
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.CustomDomains))
        {
            foreach (var raw in settings.CustomDomains.Split(['\r', '\n', ',', ';', ' '], StringSplitOptions.RemoveEmptyEntries))
            {
                var clean = raw.Trim().ToLowerInvariant();
                if (clean.StartsWith("http://", StringComparison.Ordinal)) clean = clean[7..];
                if (clean.StartsWith("https://", StringComparison.Ordinal)) clean = clean[8..];
                int slash = clean.IndexOf('/');
                if (slash > 0) clean = clean[..slash];
                clean = clean.TrimStart('.', '*');
                if (clean.Contains('.') && !clean.Any(char.IsWhiteSpace))
                    set.Add(clean);
            }
        }

        return set.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }
}

/// <summary>Сохраняемые настройки точечного гео-обхода TikTok / Split-Tunnel Proxy.</summary>
public sealed class GeoProxySettings
{
    /// <summary>Локальный порт Split-Tunnel HTTP/PAC прокси (по умолчанию 10808).</summary>
    public int LocalPort { get; set; } = 10808;

    /// <summary>Автоматически прописывать системный PAC (AutoConfigURL) в Windows — работает прямо в вашем браузере!</summary>
    public bool AutoConfigureSystemPac { get; set; } = true;

    /// <summary>Включить встроенный авто-поиск живых зарубежных узлов (DE/NL/FR/GB/PL/US) с проверкой TikTok.</summary>
    public bool EnableAutoFreeProxyHunt { get; set; } = true;

    /// <summary>Турбо-CDN: через прокси идут только страницы/API TikTok, а тяжёлое видео CDN идёт напрямую (макс. скорость).</summary>
    public bool TikTokTurboDirectVideo { get; set; } = false;

    /// <summary>Автоматически запускать гео-обход при открытии Nebula.</summary>
    public bool AutoStartWithApp { get; set; } = false;

    /// <summary>Включённые наборы гео-обхода (по умолчанию только TikTok).</summary>
    public List<string> EnabledGeoPacks { get; set; } = ["tiktok"];

    /// <summary>Дополнительные пользовательские домены для гео-обхода (по одному на строку).</summary>
    public string CustomDomains { get; set; } = string.Empty;

    /// <summary>Свои зарубежные прокси (socks5://user:pass@host:port или http://host:port, по одному на строку).</summary>
    public string CustomUpstreams { get; set; } = string.Empty;

    public void EnsureValidDefaults()
    {
        if (LocalPort < 1024 || LocalPort > 65535)
            LocalPort = 10808;
        EnabledGeoPacks ??= ["tiktok"];
        CustomDomains ??= string.Empty;
        CustomUpstreams ??= string.Empty;
    }

    public GeoProxySettings Clone() => new()
    {
        LocalPort = LocalPort,
        AutoConfigureSystemPac = AutoConfigureSystemPac,
        EnableAutoFreeProxyHunt = EnableAutoFreeProxyHunt,
        TikTokTurboDirectVideo = TikTokTurboDirectVideo,
        AutoStartWithApp = AutoStartWithApp,
        EnabledGeoPacks = [.. EnabledGeoPacks],
        CustomDomains = CustomDomains,
        CustomUpstreams = CustomUpstreams
    };
}

/// <summary>Живой снимок состояния TikTok / Гео-обхода.</summary>
public sealed record GeoProxyStatus(
    GeoProxyState State,
    string StatusText,
    int LocalPort,
    bool PacActive,
    GeoProxyEndpoint? ActiveUpstream,
    int HealthyPoolCount,
    int ActiveConnections,
    long TotalRequests,
    long FailoversCount,
    long BytesTransferred,
    string? LastError = null);
