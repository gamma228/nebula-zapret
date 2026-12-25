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

/// <summary>Описание одного зарубежного узла выхода для точечного обхода нейросетей и TikTok.</summary>
public sealed record GeoProxyEndpoint(
    UpstreamProxyScheme Scheme,
    string Host,
    int Port,
    string? Username = null,
    string? Password = null,
    string Country = "EU",
    bool IsCustom = false,
    int LatencyMs = 0,
    bool IsAlive = true,
    string? VerifiedTag = null)
{
    public string DisplayAddress => $"{Scheme.ToString().ToLowerInvariant()}://{Host}:{Port}";

    public string DisplayLabel
    {
        get
        {
            var tag = string.IsNullOrWhiteSpace(VerifiedTag) ? "" : $" · {VerifiedTag}";
            return LatencyMs > 0
                ? $"[{Country}] {Scheme.ToString().ToUpperInvariant()} {Host}:{Port} ({LatencyMs} мс{tag})"
                : $"[{Country}] {Scheme.ToString().ToUpperInvariant()} {Host}:{Port}{tag}";
        }
    }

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

/// <summary>Набор доменов одного гео-заблокированного сервиса для PAC (браузеры) и SNI-роутера (приложения/IDE).</summary>
public sealed record GeoServicePack(
    string Id,
    string Name,
    string Description,
    bool IsAiPack,
    IReadOnlyList<string> Domains,
    IReadOnlyList<string> ExactHostsEntries);

/// <summary>
/// Полный каталог наборов для AI Unlocker и гео-обхода (браузеры + десктопные приложения + IDE + CLI).
/// Игры, Discord, YouTube, Gmail, Поиск Google и банки НИКОГДА не попадают в эти списки — всегда идут DIRECT.
/// </summary>
public static class GeoServicePacks
{
    public static IReadOnlyList<string> AllAiPackIds { get; } =
    [
        "ai_google", "ai_openai", "ai_anthropic", "ai_coding", "ai_other"
    ];

    public static IReadOnlyList<string> AllAiAndTikTokPackIds { get; } =
    [
        "ai_google", "ai_openai", "ai_anthropic", "ai_coding", "ai_other", "tiktok"
    ];

    public static IReadOnlyList<string> AllSoftwareAndGamesPackIds { get; } =
    [
        "creative_design", "games_geo", "dev_cloud", "streaming_media", "voice_comms"
    ];

    public static IReadOnlyList<string> AllPackIds { get; } =
    [
        "ai_google", "ai_openai", "ai_anthropic", "ai_coding", "ai_other",
        "tiktok", "creative_design", "games_geo", "dev_cloud", "spotify",
        "streaming_media", "social_geo", "voice_comms"
    ];

    public static IReadOnlyList<string> TikTokCoreApiDomains { get; } =
    [
        "tiktok.com", "tiktokv.com", "tiktokv.eu", "tiktokv.us", "tiktokw.eu", "tiktokw.us",
        "musical.ly", "sgsnssdk.com", "isnssdk.com", "byteoversea.com", "bytedance.com"
    ];

    public static IReadOnlyList<string> TikTokMediaCdnDomains { get; } =
    [
        "tiktokcdn.com", "tiktokcdn-eu.com", "tiktokcdn-us.com", "tiktokcdn-in.com",
        "ttwstatic.com", "ttlivecdn.com", "ibytedtos.com", "ibyteimg.com", "muscdn.com",
        "bytefcdn-oversea.com", "bytefcdn-ttpeu.com"
    ];

    public static IReadOnlyList<GeoServicePack> All { get; } =
    [
        new(
            "ai_google",
            "Google Gemini, Antigravity, AI Studio & NotebookLM",
            "Веб-сайт Gemini, приложение Gemini, Google Antigravity IDE, AI Studio, NotebookLM, Veo/Flow, Code Assist и API",
            IsAiPack: true,
            Domains:
            [
                "gemini.google.com", "aistudio.google.com", "makersuite.google.com", "notebooklm.google.com",
                "labs.google", "labs.google.com", "jules.google.com", "deepmind.google", "codeassist.google.com",
                "antigravity.google", "generativelanguage.googleapis.com",
                "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "autopush-cloudcode-pa.googleapis.com",
                "antigravity-pa.googleapis.com", "daily-antigravity-pa.googleapis.com",
                "aisandbox-pa.googleapis.com", "alkalimakersuite-pa.clients6.google.com",
                "proactivebackend-pa.googleapis.com", "robinfrontend-pa.googleapis.com", "waa-pa.googleapis.com"
            ],
            ExactHostsEntries:
            [
                "gemini.google.com", "aistudio.google.com", "makersuite.google.com", "notebooklm.google.com",
                "labs.google", "labs.google.com", "jules.google.com", "deepmind.google", "codeassist.google.com",
                "antigravity.google", "www.antigravity.google", "generativelanguage.googleapis.com",
                "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "autopush-cloudcode-pa.googleapis.com",
                "antigravity-pa.googleapis.com", "daily-antigravity-pa.googleapis.com",
                "aisandbox-pa.googleapis.com", "alkalimakersuite-pa.clients6.google.com",
                "proactivebackend-pa.googleapis.com", "robinfrontend-pa.googleapis.com", "waa-pa.googleapis.com"
            ]),

        new(
            "ai_openai",
            "ChatGPT, Sora, Codex & OpenAI (Сайт + Desktop App + API)",
            "ChatGPT веб и приложение Windows, Sora, OpenAI Platform, авторизация и API",
            IsAiPack: true,
            Domains:
            [
                "chatgpt.com", "openai.com", "sora.com", "oaistatic.com", "oaiusercontent.com"
            ],
            ExactHostsEntries:
            [
                "chatgpt.com", "www.chatgpt.com", "ab.chatgpt.com", "ws.chatgpt.com", "sora.chatgpt.com",
                "openai.com", "www.openai.com", "api.openai.com", "chat.openai.com", "platform.openai.com",
                "auth.openai.com", "auth0.openai.com", "desktop.chat.openai.com", "ios.chat.openai.com", "android.chat.openai.com",
                "sora.com", "www.sora.com", "cdn.oaistatic.com", "files.oaiusercontent.com", "oaiusercontent.com"
            ]),

        new(
            "ai_anthropic",
            "Claude, Claude Desktop & Claude Code CLI",
            "Веб-версия claude.ai, десктопное приложение Claude Desktop, Claude Code CLI и Anthropic API",
            IsAiPack: true,
            Domains:
            [
                "claude.ai", "anthropic.com"
            ],
            ExactHostsEntries:
            [
                "claude.ai", "www.claude.ai", "anthropic.com", "www.anthropic.com",
                "api.anthropic.com", "console.anthropic.com", "docs.anthropic.com", "statsig.anthropic.com"
            ]),

        new(
            "ai_coding",
            "Cursor, GitHub Copilot, Windsurf, JetBrains AI, v0 & Bolt",
            "AI-редакторы и IDE: Cursor, Copilot (VS Code / JetBrains), Windsurf/Codeium, JetBrains AI, v0, Bolt, Lovable, Replit",
            IsAiPack: true,
            Domains:
            [
                "cursor.com", "cursor.sh", "cursorapi.com",
                "githubcopilot.com", "copilot-proxy.githubusercontent.com", "copilot-telemetry.githubusercontent.com",
                "copilot.microsoft.com", "sydney.bing.com",
                "windsurf.com", "codeium.com", "jetbrains.ai",
                "v0.dev", "v0.app", "bolt.new", "lovable.dev", "replit.com", "augmentcode.com"
            ],
            ExactHostsEntries:
            [
                "cursor.com", "www.cursor.com", "downloads.cursor.com",
                "api2.cursor.sh", "api3.cursor.sh", "api4.cursor.sh", "repo42.cursor.sh", "marketplace.cursorapi.com",
                "api.githubcopilot.com", "api.individual.githubcopilot.com", "api.business.githubcopilot.com",
                "copilot-proxy.githubusercontent.com", "copilot-telemetry.githubusercontent.com",
                "copilot.microsoft.com", "sydney.bing.com",
                "windsurf.com", "www.windsurf.com", "codeium.com", "server.codeium.com", "api.codeium.com",
                "api.jetbrains.ai", "v0.dev", "v0.app", "bolt.new", "lovable.dev", "replit.com", "augmentcode.com"
            ]),

        new(
            "ai_other",
            "Grok, Perplexity, Midjourney, Suno, ElevenLabs, Runway & др.",
            "Grok/xAI, Perplexity, Midjourney, Suno, ElevenLabs, Runway, Kling, Luma, HeyGen, Poe, Character.AI, Mistral, Groq, OpenRouter, Canva, Notion",
            IsAiPack: true,
            Domains:
            [
                "grok.com", "x.ai", "perplexity.ai", "midjourney.com",
                "suno.com", "suno.ai", "elevenlabs.io", "runwayml.com",
                "klingai.com", "luma.ai", "lumalabs.ai", "hailuoai.video", "heygen.com",
                "character.ai", "poe.com", "mistral.ai", "cohere.com",
                "openrouter.ai", "together.ai", "groq.com", "replicate.com",
                "civitai.com", "huggingface.co", "canva.com", "notion.so", "deepseek.com"
            ],
            ExactHostsEntries:
            [
                "grok.com", "www.grok.com", "x.ai", "api.x.ai",
                "perplexity.ai", "www.perplexity.ai", "midjourney.com", "www.midjourney.com", "cdn.midjourney.com",
                "suno.com", "www.suno.com", "suno.ai", "studio-api.prod.suno.com",
                "elevenlabs.io", "www.elevenlabs.io", "api.elevenlabs.io",
                "runwayml.com", "app.runwayml.com", "klingai.com", "luma.ai", "lumalabs.ai", "heygen.com",
                "character.ai", "neo.character.ai", "poe.com",
                "mistral.ai", "chat.mistral.ai", "api.mistral.ai", "cohere.com",
                "openrouter.ai", "together.ai", "groq.com", "api.groq.com", "replicate.com",
                "civitai.com", "huggingface.co", "canva.com", "www.canva.com", "notion.so", "www.notion.so",
                "deepseek.com", "chat.deepseek.com"
            ]),

        new(
            "tiktok",
            "TikTok (Новые видео и рекомендации)",
            "Основной сайт, лента рекомендаций FYP, авторизация, лайки, комментарии и видео CDN",
            IsAiPack: false,
            Domains: [.. TikTokCoreApiDomains, .. TikTokMediaCdnDomains],
            ExactHostsEntries: ["tiktok.com", "www.tiktok.com", "m.tiktok.com", "webcast.tiktok.com"]),

        new(
            "spotify",
            "Spotify (Веб + Desktop App)",
            "Веб-плеер, десктопное приложение, авторизация и рекомендации Spotify без VPN на весь ПК",
            IsAiPack: false,
            Domains: ["spotify.com", "scdn.co", "spotifycdn.com"],
            ExactHostsEntries: ["spotify.com", "www.spotify.com", "open.spotify.com", "accounts.spotify.com", "api.spotify.com", "spclient.wg.spotify.com"]),

        new(
            "creative_design",
            "Дизайн и работа (Figma, Canva, Miro, Adobe, Notion, DeepL)",
            "Figma, Canva, Miro, Adobe Creative Cloud, Notion, Behance, Dribbble, Framer, Linear, Grammarly, DeepL (сайты + приложения)",
            IsAiPack: false,
            Domains:
            [
                "figma.com", "canva.com", "miro.com", "realtimeboard.com", "notion.so",
                "adobe.com", "adobelogin.com", "adobe.io", "behance.net", "dribbble.com",
                "framer.com", "linear.app", "grammarly.com", "deepl.com"
            ],
            ExactHostsEntries:
            [
                "figma.com", "www.figma.com", "static.figma.com",
                "canva.com", "www.canva.com",
                "miro.com", "www.miro.com", "realtimeboard.com",
                "notion.so", "www.notion.so",
                "adobe.com", "www.adobe.com", "auth.services.adobe.com", "ims-na1.adobelogin.com", "cc-api-data.adobe.io",
                "behance.net", "www.behance.net", "dribbble.com", "framer.com", "linear.app",
                "grammarly.com", "api.grammarly.com", "deepl.com", "www.deepl.com", "api-free.deepl.com"
            ]),

        new(
            "games_geo",
            "Игры и лаунчеры (Supercell, Epic, EA, Ubisoft, NexusMods, Riot)",
            "Brawl Stars / Supercell, Epic Games Store, EA App, Ubisoft Connect, Battle.net, Rockstar, NexusMods, CurseForge, Modrinth, Xbox, PlayStation",
            IsAiPack: false,
            Domains:
            [
                "supercell.com", "brawlstars.com", "clashroyale.com", "clashofclans.com",
                "epicgames.com", "nexusmods.com", "curseforge.com", "modrinth.com",
                "ea.com", "origin.com", "ubisoft.com", "riotgames.com", "battle.net", "blizzard.com",
                "rockstargames.com", "xbox.com", "playstation.com", "nintendo.com"
            ],
            ExactHostsEntries:
            [
                "supercell.com", "store.supercell.com", "id.supercell.com", "brawlstars.com", "clashroyale.com", "clashofclans.com",
                "epicgames.com", "store.epicgames.com", "launcher-public-service-prod06.ol.epicgames.com", "account-public-service-prod.ol.epicgames.com",
                "nexusmods.com", "www.nexusmods.com", "api.nexusmods.com", "curseforge.com", "www.curseforge.com", "modrinth.com",
                "ea.com", "www.ea.com", "origin.com", "ubisoft.com", "connect.ubisoft.com",
                "riotgames.com", "auth.riotgames.com", "battle.net", "blizzard.com",
                "rockstargames.com", "socialclub.rockstargames.com", "xbox.com", "playstation.com", "store.playstation.com", "nintendo.com"
            ]),

        new(
            "dev_cloud",
            "Софт, драйверы и разработка (Docker, JetBrains, Intel, NVIDIA, AMD)",
            "Docker Hub, JetBrains IDE, драйверы Intel/NVIDIA/AMD, Dell/HP, VMware, Oracle, Atlassian/Jira/Trello, LinkedIn, Medium, Coursera, Vercel, Supabase",
            IsAiPack: false,
            Domains:
            [
                "docker.com", "docker.io", "jetbrains.com",
                "intel.com", "amd.com", "nvidia.com",
                "dell.com", "hp.com", "cisco.com", "broadcom.com", "vmware.com", "oracle.com",
                "atlassian.com", "jira.com", "trello.com",
                "linkedin.com", "medium.com", "coursera.org", "udemy.com", "kaggle.com",
                "mongodb.com", "supabase.com", "vercel.com", "netlify.com", "render.com", "fly.io"
            ],
            ExactHostsEntries:
            [
                "docker.com", "hub.docker.com", "registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com",
                "jetbrains.com", "www.jetbrains.com", "account.jetbrains.com", "download.jetbrains.com", "plugins.jetbrains.com",
                "intel.com", "www.intel.com", "downloadmirror.intel.com",
                "amd.com", "www.amd.com", "drivers.amd.com",
                "nvidia.com", "www.nvidia.com", "us.download.nvidia.com",
                "dell.com", "hp.com", "cisco.com", "broadcom.com", "vmware.com", "oracle.com",
                "atlassian.com", "trello.com", "linkedin.com", "www.linkedin.com", "medium.com", "www.medium.com",
                "coursera.org", "www.coursera.org", "udemy.com", "kaggle.com",
                "mongodb.com", "supabase.com", "vercel.com", "netlify.com", "render.com", "fly.io"
            ]),

        new(
            "streaming_media",
            "Кино, аниме и медиа (Netflix, Crunchyroll, Tidal, Deezer, Patreon, Vimeo)",
            "Netflix, Crunchyroll, SoundCloud, Tidal, Deezer, Patreon, Vimeo, IMDb",
            IsAiPack: false,
            Domains:
            [
                "netflix.com", "crunchyroll.com", "tidal.com", "deezer.com",
                "patreon.com", "vimeo.com", "soundcloud.com", "imdb.com", "rottentomatoes.com"
            ],
            ExactHostsEntries:
            [
                "netflix.com", "www.netflix.com", "crunchyroll.com", "www.crunchyroll.com",
                "tidal.com", "listen.tidal.com", "deezer.com", "www.deezer.com",
                "patreon.com", "www.patreon.com", "vimeo.com", "www.vimeo.com",
                "soundcloud.com", "www.soundcloud.com", "imdb.com", "www.imdb.com"
            ]),

        new(
            "social_geo",
            "Соцсети (Instagram, Threads, X / Twitter, Facebook, Reddit, Quora)",
            "Instagram, Threads, X/Twitter, Facebook, Reddit, Quora и Pinterest через зарубежный IP",
            IsAiPack: false,
            Domains:
            [
                "instagram.com", "cdninstagram.com", "threads.net",
                "x.com", "twitter.com", "twimg.com",
                "facebook.com", "fbcdn.net", "quora.com", "reddit.com", "redd.it", "redditmedia.com", "pinterest.com"
            ],
            ExactHostsEntries:
            [
                "instagram.com", "www.instagram.com", "i.instagram.com",
                "threads.net", "www.threads.net",
                "x.com", "www.x.com", "api.x.com", "twitter.com", "www.twitter.com",
                "facebook.com", "www.facebook.com",
                "quora.com", "www.quora.com", "reddit.com", "www.reddit.com", "old.reddit.com", "pinterest.com", "www.pinterest.com"
            ]),

        new(
            "voice_comms",
            "Связь и рабочие чаты (Slack, Zoom, WhatsApp Web, Signal, Viber, Element)",
            "Slack, Zoom, WhatsApp Web, Signal, Viber, Google Meet, Element / Matrix",
            IsAiPack: false,
            Domains:
            [
                "slack.com", "zoom.us", "whatsapp.com", "signal.org", "viber.com",
                "meet.google.com", "element.io", "matrix.org"
            ],
            ExactHostsEntries:
            [
                "slack.com", "app.slack.com", "zoom.us", "www.zoom.us",
                "whatsapp.com", "web.whatsapp.com", "signal.org", "chat.signal.org",
                "viber.com", "www.viber.com", "meet.google.com", "element.io", "app.element.io", "matrix.org"
            ])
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

        foreach (var custom in ParseCustomDomains(settings.CustomDomains))
            set.Add(custom);

        return set.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Возвращает точные хосты для записи в # BEGIN NEBULA AI UNLOCKER (127.0.0.2 -> SNI-роутер для десктопных приложений и IDE).</summary>
    public static IReadOnlyList<string> ResolveExactHostsEntries(GeoProxySettings settings)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var pack in All)
        {
            if (!settings.EnabledGeoPacks.Contains(pack.Id, StringComparer.OrdinalIgnoreCase))
                continue;

            foreach (var h in pack.ExactHostsEntries)
                set.Add(h);
        }

        foreach (var custom in ParseCustomDomains(settings.CustomDomains))
            set.Add(custom);

        return set.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static bool HasAnyAiPackEnabled(GeoProxySettings settings) =>
        All.Any(p => p.IsAiPack && settings.EnabledGeoPacks.Contains(p.Id, StringComparer.OrdinalIgnoreCase));

    public static bool HasTikTokEnabled(GeoProxySettings settings) =>
        settings.EnabledGeoPacks.Contains("tiktok", StringComparer.OrdinalIgnoreCase);

    private static IEnumerable<string> ParseCustomDomains(string? rawText)
    {
        if (string.IsNullOrWhiteSpace(rawText))
            yield break;

        foreach (var raw in rawText.Split(['\r', '\n', ',', ';', ' '], StringSplitOptions.RemoveEmptyEntries))
        {
            var clean = raw.Trim().ToLowerInvariant();
            if (clean.StartsWith("http://", StringComparison.Ordinal)) clean = clean[7..];
            if (clean.StartsWith("https://", StringComparison.Ordinal)) clean = clean[8..];
            int slash = clean.IndexOf('/');
            if (slash > 0) clean = clean[..slash];
            clean = clean.TrimStart('.', '*');
            if (clean.Contains('.') && !clean.Any(char.IsWhiteSpace))
                yield return clean;
        }
    }
}

/// <summary>Сохраняемые настройки AI Unlocker и TikTok / Гео-обхода (Split-Tunnel PAC + SNI Router).</summary>
public sealed class GeoProxySettings
{
    /// <summary>Локальный порт Split-Tunnel HTTP/PAC прокси (по умолчанию 10808).</summary>
    public int LocalPort { get; set; } = 10808;

    /// <summary>Автоматически прописывать системный PAC (AutoConfigURL) в Windows — работает в браузерах (включая DoH).</summary>
    public bool AutoConfigureSystemPac { get; set; } = true;

    /// <summary>
    /// Прозрачный SNI-роутер (127.0.0.2:443 + hosts без MITM) — ловит десктопные приложения, IDE и CLI
    /// (Antigravity, Gemini App, ChatGPT Desktop, Claude Desktop, Cursor, Copilot, Python/Node SDK).
    /// </summary>
    public bool EnableDesktopAppSniRouter { get; set; } = true;

    /// <summary>Включить встроенный авто-поиск живых зарубежных узлов (DE/NL/PL/FR/GB/US).</summary>
    public bool EnableAutoFreeProxyHunt { get; set; } = true;

    /// <summary>Турбо-CDN: через прокси идут только страницы/API TikTok, а тяжёлое видео CDN идёт напрямую.</summary>
    public bool TikTokTurboDirectVideo { get; set; } = false;

    /// <summary>Автоматически запускать AI / Гео-обход при открытии Nebula.</summary>
    public bool AutoStartWithApp { get; set; } = false;

    /// <summary>Включённые наборы (по умолчанию: все 5 пакетов нейросетей + TikTok).</summary>
    public List<string> EnabledGeoPacks { get; set; } =
    [
        "ai_google",
        "ai_openai",
        "ai_anthropic",
        "ai_coding",
        "ai_other",
        "tiktok"
    ];

    /// <summary>Дополнительные пользовательские домены для гео-обхода (по одному на строку).</summary>
    public string CustomDomains { get; set; } = string.Empty;

    /// <summary>Свои зарубежные прокси (socks5://user:pass@host:port или http://host:port, по одному на строку).</summary>
    public string CustomUpstreams { get; set; } = string.Empty;

    public void EnsureValidDefaults()
    {
        if (LocalPort < 1024 || LocalPort > 65535)
            LocalPort = 10808;
        EnabledGeoPacks ??= [.. GeoServicePacks.AllAiAndTikTokPackIds];
        // Миграция старого ID "openai" из v3.6.0 -> "ai_openai"
        for (int i = 0; i < EnabledGeoPacks.Count; i++)
        {
            if (EnabledGeoPacks[i].Equals("openai", StringComparison.OrdinalIgnoreCase))
                EnabledGeoPacks[i] = "ai_openai";
        }
        CustomDomains ??= string.Empty;
        CustomUpstreams ??= string.Empty;
    }

    public GeoProxySettings Clone() => new()
    {
        LocalPort = LocalPort,
        AutoConfigureSystemPac = AutoConfigureSystemPac,
        EnableDesktopAppSniRouter = EnableDesktopAppSniRouter,
        EnableAutoFreeProxyHunt = EnableAutoFreeProxyHunt,
        TikTokTurboDirectVideo = TikTokTurboDirectVideo,
        AutoStartWithApp = AutoStartWithApp,
        EnabledGeoPacks = [.. EnabledGeoPacks],
        CustomDomains = CustomDomains,
        CustomUpstreams = CustomUpstreams
    };
}

/// <summary>Живой снимок состояния AI Unlocker и TikTok / Гео-обхода.</summary>
public sealed record GeoProxyStatus(
    GeoProxyState State,
    string StatusText,
    int LocalPort,
    bool PacActive,
    bool SniRouterActive,
    int PinnedHostsCount,
    GeoProxyEndpoint? ActiveUpstream,
    int HealthyPoolCount,
    int ActiveConnections,
    long TotalRequests,
    long FailoversCount,
    long BytesTransferred,
    string? LastError = null);
