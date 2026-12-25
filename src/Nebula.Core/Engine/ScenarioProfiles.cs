using Nebula.Core.Models;

namespace Nebula.Core.Engine;

/// <summary>Быстрый сценарий работы Nebula в 1 клик.</summary>
public sealed record ScenarioProfile(
    string Id,
    string Name,
    string Tag,
    string Description,
    Action<NebulaSettings> Apply);

/// <summary>
/// Фирменные сценарии Nebula: переключают сразу весь комплекс параметров
/// (режим оркестратора/пресета, YouTube WS, игровой фильтр, QUIC, повторы) в 1 клик.
/// </summary>
public static class ScenarioProfiles
{
    public static IReadOnlyList<ScenarioProfile> All { get; } =
    [
        new(
            "universal",
            "Универсальный",
            "Автопилот",
            "Умный оркестратор Nebula с CDN-группировкой + YouTube 4K + Discord Voice + игровой фильтр.",
            s =>
            {
                s.ActiveScenarioId = "universal";
                s.LaunchMode = LaunchMode.SmartOrchestrator;
                s.GameFilterMode = GameFilterMode.All;
                s.YoutubeWsMode = YoutubeWsMode.WsDisorder;
                s.Tuning.TlsFakeBlob = "default";
                s.Tuning.QuicFakeBlob = "default";
                s.Tuning.RepeatsProfile = RepeatsProfile.Normal;
                s.Tuning.QuicMode = QuicBypassMode.UpgradeV2;
                s.Orchestrator.FailsThreshold = 2;
                s.Orchestrator.WindowSeconds = 60;
                s.Orchestrator.RetransThreshold = 3;
                s.Orchestrator.SendResetOnSilentDrop = false;
            }),

        new(
            "gaming",
            "Киберспорт / Игры",
            "Мин. пинг",
            "Нулевая задержка для онлайн-игр, Discord Voice и Steam/Riot/Roblox без тяжёлого перехвата.",
            s =>
            {
                s.ActiveScenarioId = "gaming";
                s.LaunchMode = LaunchMode.Preset;
                s.SelectedStrategyId = "nebula-gaming-ultra";
                s.GameFilterMode = GameFilterMode.All;
                s.YoutubeWsMode = YoutubeWsMode.Disabled;
                s.Tuning.TlsFakeBlob = "default";
                s.Tuning.QuicFakeBlob = "default";
                s.Tuning.RepeatsProfile = RepeatsProfile.Light;
                s.Tuning.QuicMode = QuicBypassMode.Standard;
            }),

        new(
            "cinema4k",
            "Кинотеатр 4K",
            "YouTube / Twitch",
            "Максимальный пробив видеопотоков 4K: усиленный YouTube WS (ws-disorder2) + QUIC v2 Upgrade.",
            s =>
            {
                s.ActiveScenarioId = "cinema4k";
                s.LaunchMode = LaunchMode.Preset;
                s.SelectedStrategyId = "nebula-youtube-4k";
                s.GameFilterMode = GameFilterMode.Disabled;
                s.YoutubeWsMode = YoutubeWsMode.WsDisorder2;
                s.Tuning.TlsFakeBlob = "default";
                s.Tuning.QuicFakeBlob = "quic_google2";
                s.Tuning.RepeatsProfile = RepeatsProfile.Normal;
                s.Tuning.QuicMode = QuicBypassMode.UpgradeV2;
            }),

        new(
            "stealth",
            "Стелс (Жёсткий ТСПУ)",
            "Белые SNI",
            "Маскировка под российские белые SNI (Sferum / Max.ru / 4PDA), усиленные повторы и ws-fake.",
            s =>
            {
                s.ActiveScenarioId = "stealth";
                s.LaunchMode = LaunchMode.Preset;
                s.SelectedStrategyId = "nebula-stealth-white";
                s.GameFilterMode = GameFilterMode.All;
                s.YoutubeWsMode = YoutubeWsMode.WsFake;
                s.Tuning.TlsFakeBlob = "tls_onetrust";
                s.Tuning.QuicFakeBlob = "quic_lemana";
                s.Tuning.RepeatsProfile = RepeatsProfile.Aggressive;
                s.Tuning.QuicMode = QuicBypassMode.UpgradeV2;
            })
    ];
}
