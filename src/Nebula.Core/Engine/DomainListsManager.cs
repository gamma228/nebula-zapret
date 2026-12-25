using System.Text;
using Nebula.Core.Models;

namespace Nebula.Core.Engine;

/// <summary>Встроенный набор доменов для популярного сервиса.</summary>
public sealed record ServiceDomainPack(
    string Id,
    string Name,
    string Description,
    IReadOnlyList<string> Domains);

/// <summary>
/// Управляет пользовательскими списками доменов, тематическими наборами сервисов,
/// списком исключений (банки/Госуслуги) и режимами ipset-all.txt (Loaded / None / Any).
/// </summary>
public sealed class DomainListsManager
{
    public const string PacksBeginMarker = "# BEGIN NEBULA SERVICE PACKS";
    public const string PacksEndMarker = "# END NEBULA SERVICE PACKS";
    public const string IpSetNoneSentinel = "203.0.113.113/32";
    public const string FlowsealIpSetUrl = "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/ipset-service.txt";

    public static IReadOnlyList<ServiceDomainPack> BuiltInPacks { get; } =
    [
        new("youtube", "YouTube", "Видео, превью и API YouTube", [
            "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "youtubei.googleapis.com"
        ]),
        new("discord", "Discord", "Чат, шлюз, вложения, медиа и голос", [
            "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com", "dis.gd"
        ]),
        new("cloudflare", "Cloudflare / ECH", "Сайты и игры за Cloudflare CDN", [
            "cloudflare.com", "cdnjs.cloudflare.com", "cloudflare-ech.com", "encryptedsni.com", "workers.dev", "pages.dev"
        ]),
        new("steam", "Steam", "Магазин, сообщество и загрузки Steam", [
            "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steam-chat.com"
        ]),
        new("twitch", "Twitch + 7TV", "Стримы Twitch и расширения чата", [
            "twitch.tv", "ttvnw.net", "jtvnw.net", "live-video.net", "7tv.app", "7tv.io", "betterttv.net", "frankerfacez.com"
        ]),
        new("ai", "Нейросети (AI)", "ChatGPT, Claude, Gemini, Perplexity, Grok", [
            "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
            "claude.ai", "anthropic.com", "gemini.google.com", "perplexity.ai", "grok.com", "x.ai", "huggingface.co"
        ]),
        new("games", "Игры (Roblox, VRChat, Riot, Epic, EA)", "Лаунчеры, авторизация и игровые CDN текстур и звука", [
            "roblox.com", "rbxcdn.com", "tr.rbxcdn.com", "trak.rbxcdn.com", "rbxtrk.com", "rbxinfra.net", "rbx.com", "robloxlabs.com", "simulprod.com",
            "vrchat.com", "vrchat.cloud", "epicgames.com", "unrealengine.com",
            "riotgames.com", "leagueoflegends.com", "ea.com", "battle.net", "ubisoft.com", "rockstargames.com"
        ]),
        new("social", "Соцсети и музыка", "SoundCloud, Spotify, X/Twitter, Instagram, Reddit", [
            "soundcloud.com", "sndcdn.com", "soundcloud.cloud",
            "spotify.com", "scdn.co", "spotifycdn.com",
            "x.com", "twitter.com", "twimg.com", "t.co",
            "instagram.com", "cdninstagram.com", "reddit.com", "redd.it", "pinterest.com"
        ]),
        new("dev", "Разработка", "GitHub, Docker, npm, PyPI, Figma, Notion", [
            "github.com", "githubusercontent.com", "githubassets.com",
            "docker.com", "docker.io", "npmjs.org", "pypi.org", "figma.com", "notion.so", "jetbrains.com"
        ]),
        new("telegram", "Telegram Web", "Веб-клиент и ссылки t.me", [
            "telegram.org", "t.me", "web.telegram.org", "telegram.me"
        ]),
        new("tiktok", "TikTok (DPI + CDN)", "Домены TikTok и видео CDN (для снятия DPI-торможения провайдера)", [
            "tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-eu.com", "tiktokcdn-us.com",
            "byteoversea.com", "ttwstatic.com", "ibytedtos.com", "ibyteimg.com", "muscdn.com", "musical.ly"
        ]),
        new("comms", "Мессенджеры и звонки", "WhatsApp, Viber, Signal, Element/Matrix, TeamSpeak, Slack, Zoom", [
            "whatsapp.com", "whatsapp.net", "web.whatsapp.com", "viber.com", "signal.org",
            "whispersystems.org", "element.io", "matrix.org", "teamspeak.com", "slack.com", "zoom.us"
        ]),
        new("mods_gaming", "Моды, Minecraft и FACEIT", "NexusMods, CurseForge, Modrinth, Minecraft, FACEIT, Supercell, Itch.io, GOG", [
            "nexusmods.com", "curseforge.com", "modrinth.com", "minecraft.net", "mojang.com",
            "xboxlive.com", "faceit.com", "hltv.org", "itch.io", "gog.com", "humblebundle.com",
            "supercell.com", "brawlstars.com", "clashroyale.com", "wargaming.net", "escapefromtarkov.com",
            "bungie.net", "warframe.com", "hoyoverse.com"
        ]),
        new("anime_media", "Аниме, кино и книги", "Shikimori, Crunchyroll, MangaDex, Patreon, Vimeo, Rutracker, Flibusta, Archive", [
            "shikimori.one", "shikimori.me", "crunchyroll.com", "mangadex.org", "patreon.com",
            "vimeo.com", "vimeocdn.com", "rutracker.org", "nnmclub.to", "rutor.info",
            "flibusta.is", "hdrezka.ag", "imdb.com", "archive.org"
        ]),
        new("design_work", "Дизайн, работа и переводы", "Figma, Notion, Miro, Canva, DeepL, Grammarly, Trello, Behance, Dribbble", [
            "figma.com", "notion.so", "miro.com", "canva.com", "deepl.com", "grammarly.com",
            "trello.com", "atlassian.com", "behance.net", "dribbble.com", "framer.com", "linear.app"
        ]),
        new("drivers_soft", "Драйверы, софт и облака", "Intel, NVIDIA, AMD, JetBrains, Adobe, Docker, Mega, Proton, Dropbox, GitLab", [
            "intel.com", "nvidia.com", "amd.com", "jetbrains.com", "adobe.com", "docker.com", "docker.io",
            "mega.nz", "mega.io", "proton.me", "protonmail.com", "dropbox.com",
            "sourceforge.net", "codeberg.org", "gitlab.com", "vercel.com", "supabase.com"
        ]),
        new("music_audio", "Музыка и аудио", "SoundCloud, Spotify, Bandcamp, Tidal, Deezer, Last.fm, Genius", [
            "soundcloud.com", "sndcdn.com", "soundcloud.cloud", "spotify.com", "scdn.co", "spotifycdn.com",
            "bandcamp.com", "bcbits.com", "tidal.com", "deezer.com", "last.fm", "genius.com"
        ]),
        new("knowledge", "Знания, архивы и форумы", "Wikipedia, Archive.org, StackOverflow, Medium, Substack, Quora, Reddit", [
            "wikipedia.org", "wikimedia.org", "archive.org", "web.archive.org",
            "stackoverflow.com", "stackexchange.com", "medium.com", "substack.com",
            "quora.com", "reddit.com", "redd.it", "redditmedia.com", "news.ycombinator.com"
        ])
    ];

    public static IReadOnlyList<string> RussianSafeExclusions { get; } =
    [
        "gosuslugi.ru",
        "sberbank.ru",
        "online.sberbank.ru",
        "tbank.ru",
        "tinkoff.ru",
        "vtb.ru",
        "alfabank.ru",
        "raiffeisen.ru",
        "ozon.ru",
        "wildberries.ru",
        "yandex.ru",
        "ya.ru",
        "vk.com",
        "mail.ru",
        "nalog.gov.ru",
        "mos.ru",
        "rzd.ru",
        "avito.ru",
        "kinopoisk.ru",
        "2gis.ru"
    ];

    private static readonly UTF8Encoding Utf8NoBom = new(false);
    private readonly NebulaPaths _paths;

    public DomainListsManager(NebulaPaths paths)
    {
        _paths = paths;
    }

    public string GeneralUserPath => Path.Combine(_paths.ListsDir, "list-general-user.txt");
    public string ExcludeUserPath => Path.Combine(_paths.ListsDir, "list-exclude-user.txt");
    public string IpSetAllPath => Path.Combine(_paths.ListsDir, "ipset-all.txt");
    public string IpSetBackupPath => Path.Combine(_paths.ListsDir, "ipset-all.txt.backup");
    public string IpSetExcludeUserPath => Path.Combine(_paths.ListsDir, "ipset-exclude-user.txt");

    /// <summary>Читает пользовательские домены (без автогенерируемого блока сервис-паков).</summary>
    public string ReadCustomBypassDomains()
    {
        if (!File.Exists(GeneralUserPath))
            return string.Empty;

        var lines = File.ReadAllLines(GeneralUserPath, Encoding.UTF8);
        var result = new List<string>();
        bool insidePacks = false;

        foreach (var raw in lines)
        {
            var trimmed = raw.Trim();
            if (trimmed == PacksBeginMarker)
            {
                insidePacks = true;
                continue;
            }

            if (trimmed == PacksEndMarker)
            {
                insidePacks = false;
                continue;
            }

            if (insidePacks)
                continue;

            if (trimmed.Equals("domain.example.abc", StringComparison.OrdinalIgnoreCase)
                || trimmed.StartsWith("# Never leave", StringComparison.OrdinalIgnoreCase)
                || trimmed.StartsWith("# Nebula custom", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(trimmed))
                result.Add(trimmed);
        }

        return string.Join(Environment.NewLine, result);
    }

    /// <summary>Сохраняет выбранные сервис-паки и пользовательские домены в list-general-user.txt.</summary>
    public void SaveBypassDomains(IEnumerable<string> enabledPackIds, string customDomainsText)
    {
        Directory.CreateDirectory(_paths.ListsDir);

        var enabledSet = new HashSet<string>(enabledPackIds, StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder();
        sb.AppendLine(PacksBeginMarker);

        var packDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pack in BuiltInPacks)
        {
            if (!enabledSet.Contains(pack.Id))
                continue;

            foreach (var domain in pack.Domains)
            {
                if (packDomains.Add(domain))
                    sb.AppendLine(domain);
            }
        }

        sb.AppendLine(PacksEndMarker);

        var customClean = NormalizeDomainLines(customDomainsText);
        if (customClean.Count == 0 && packDomains.Count == 0)
        {
            // winws2 требует непустой файл hostlist
            sb.AppendLine("domain.example.abc");
        }
        else
        {
            foreach (var d in customClean)
                sb.AppendLine(d);
        }

        File.WriteAllText(GeneralUserPath, sb.ToString(), Utf8NoBom);
    }

    public string ReadExcludedDomains()
    {
        if (!File.Exists(ExcludeUserPath))
            return string.Empty;

        var lines = File.ReadAllLines(ExcludeUserPath, Encoding.UTF8)
            .Select(l => l.Trim())
            .Where(l => !string.IsNullOrWhiteSpace(l)
                && !l.StartsWith('#')
                && !l.Equals("domain.example.abc", StringComparison.OrdinalIgnoreCase));

        return string.Join(Environment.NewLine, lines);
    }

    public void SaveExcludedDomains(string excludedDomainsText)
    {
        Directory.CreateDirectory(_paths.ListsDir);
        var lines = NormalizeDomainLines(excludedDomainsText);
        var content = lines.Count == 0
            ? "domain.example.abc" + Environment.NewLine
            : string.Join(Environment.NewLine, lines) + Environment.NewLine;
        File.WriteAllText(ExcludeUserPath, content, Utf8NoBom);
    }

    /// <summary>Добавляет базовый список российских банков и Госуслуг в исключения без дублей.</summary>
    public string MergeRussianSafeExclusions(string existingText)
    {
        var set = new HashSet<string>(NormalizeDomainLines(existingText), StringComparer.OrdinalIgnoreCase);
        foreach (var domain in RussianSafeExclusions)
            set.Add(domain);

        return string.Join(Environment.NewLine, set.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
    }

    public IpSetMode DetectIpSetMode()
    {
        if (!File.Exists(IpSetAllPath))
            return IpSetMode.Any;

        var lines = File.ReadAllLines(IpSetAllPath, Encoding.UTF8)
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .ToList();

        if (lines.Count == 0)
            return IpSetMode.Any;

        if (lines.Count <= 2 && lines.Any(l => l.Trim() == IpSetNoneSentinel))
            return IpSetMode.None;

        return IpSetMode.Loaded;
    }

    public int CountIpSetEntries()
    {
        if (!File.Exists(IpSetAllPath))
            return 0;

        return File.ReadLines(IpSetAllPath, Encoding.UTF8)
            .Count(l => !string.IsNullOrWhiteSpace(l) && !l.TrimStart().StartsWith('#') && l.Trim() != IpSetNoneSentinel);
    }

    /// <summary>Переключает режим ipset-all.txt (Loaded / None / Any) без потери резервной копии.</summary>
    public (bool Ok, string Message) SetIpSetMode(IpSetMode targetMode)
    {
        Directory.CreateDirectory(_paths.ListsDir);
        var current = DetectIpSetMode();

        if (current == IpSetMode.Loaded && File.Exists(IpSetAllPath))
            File.Copy(IpSetAllPath, IpSetBackupPath, overwrite: true);

        switch (targetMode)
        {
            case IpSetMode.None:
                File.WriteAllText(IpSetAllPath, IpSetNoneSentinel + Environment.NewLine, Utf8NoBom);
                return (true, "IPSet переключён в режим None (IP-фильтры отключены).");

            case IpSetMode.Any:
                File.WriteAllText(IpSetAllPath, string.Empty, Utf8NoBom);
                return (true, "IPSet переключён в режим Any (применяется ко всем неисключённым IP).");

            case IpSetMode.Loaded:
                if (File.Exists(IpSetBackupPath))
                {
                    File.Copy(IpSetBackupPath, IpSetAllPath, overwrite: true);
                    return (true, $"IPSet переключён в режим Loaded ({CountIpSetEntries():N0} подсетей).");
                }

                return (false, "Резервная копия ipset-all.txt.backup не найдена. Нажмите «Обновить IPSet».");

            default:
                return (false, "Неизвестный режим IPSet.");
        }
    }

    /// <summary>Обновляет ipset-all.txt напрямую из репозитория Flowseal.</summary>
    public async Task<(bool Ok, string Message)> UpdateIpSetOnlineAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("Nebula/1.0");
            var text = await http.GetStringAsync(FlowsealIpSetUrl, cancellationToken).ConfigureAwait(false);
            var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(l => l.Trim())
                .Where(l => !string.IsNullOrWhiteSpace(l))
                .ToList();

            if (lines.Count < 100)
                return (false, "Скачанный список IPSet слишком короткий — обновление отклонено.");

            Directory.CreateDirectory(_paths.ListsDir);
            var normalized = string.Join(Environment.NewLine, lines) + Environment.NewLine;
            File.WriteAllText(IpSetBackupPath, normalized, Utf8NoBom);
            File.WriteAllText(IpSetAllPath, normalized, Utf8NoBom);
            return (true, $"IPSet обновлён: {lines.Count:N0} записей.");
        }
        catch (Exception ex)
        {
            return (false, $"Не удалось обновить IPSet: {ex.GetBaseException().Message}");
        }
    }

    public static List<string> NormalizeDomainLines(string raw)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var line in (raw ?? string.Empty).Replace("\r\n", "\n").Split('\n'))
        {
            var trimmed = line.Trim();
            if (string.IsNullOrWhiteSpace(trimmed) || trimmed.StartsWith('#'))
                continue;

            // Если вставили полный URL, аккуратно вытащим хост
            if (trimmed.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
                trimmed = uri.Host;

            trimmed = trimmed.TrimEnd('/').Trim().ToLowerInvariant();
            if (trimmed.Length == 0 || trimmed.Contains(' '))
                continue;

            if (seen.Add(trimmed))
                result.Add(trimmed);
        }

        return result;
    }
}
