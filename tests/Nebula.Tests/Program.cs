using Nebula.Core.Diagnostics;
using Nebula.Core.Engine;
using Nebula.Core.Models;
using Nebula.Core.SystemTools;

namespace Nebula.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static int Main()
    {
        var repoRoot = FindRepoRoot();
        var engineRoot = Path.Combine(repoRoot, "engine");

        Run("StrategyCatalog loads all 32 built-in presets (8 Nebula + 24 Flowseal 2.0)", () =>
        {
            var paths = new NebulaPaths(repoRoot, engineRoot);
            var catalog = new StrategyCatalog(paths);
            var all = catalog.LoadAll();
            Assert(all.Count == 32, $"Expected 32 presets, got {all.Count}");
            Assert(all.Any(s => s.Id == "nebula-smart-circular" && s.IsSmartOrchestrator), "Smart Circular preset missing");
            Assert(all.Any(s => s.Id == "nebula-universal-v14"), "Nebula Universal V14 preset missing");
            Assert(all.Any(s => s.Id == "general-alt11"), "Flowseal ALT11 preset missing");
        });

        Run("StrategyCatalog compiles ALL 32 presets with zero unresolved placeholders & existing Lua/lists", () =>
        {
            var paths = new NebulaPaths(repoRoot, engineRoot);
            var catalog = new StrategyCatalog(paths);
            var settings = new NebulaSettings
            {
                GameFilterMode = GameFilterMode.All,
                YoutubeWsMode = YoutubeWsMode.WsDisorder
            };

            foreach (var strategy in catalog.LoadAll())
            {
                var compiled = catalog.Compile(strategy, settings);
                Assert(compiled.Arguments.Count > 15, $"Preset {strategy.Name} produced too few args ({compiled.Arguments.Count})");
                Assert(!compiled.CommandPreview.Contains("%BIN%"), $"Unresolved %BIN% in {strategy.Name}");
                Assert(!compiled.CommandPreview.Contains("%LISTS%"), $"Unresolved %LISTS% in {strategy.Name}");
                Assert(!compiled.CommandPreview.Contains("%LUA%"), $"Unresolved %LUA% in {strategy.Name}");
                Assert(!compiled.CommandPreview.Contains("%GameFilter"), $"Unresolved GameFilter in {strategy.Name}");
                Assert(!compiled.CommandPreview.Contains("%YoutubeWS"), $"Unresolved YoutubeWS in {strategy.Name}");

                foreach (var arg in compiled.Arguments.Where(a => a.StartsWith("--lua-init=@")))
                {
                    var luaPath = arg["--lua-init=@".Length..];
                    Assert(File.Exists(luaPath), $"Missing lua file '{luaPath}' referenced by {strategy.Name}");
                }

                foreach (var arg in compiled.Arguments)
                {
                    foreach (var prefix in new[] { "--hostlist=", "--hostlist-exclude=", "--ipset=", "--ipset-exclude=" })
                    {
                        if (arg.StartsWith(prefix, StringComparison.Ordinal))
                        {
                            var listPath = arg[prefix.Length..];
                            Assert(File.Exists(listPath), $"Missing list file '{listPath}' referenced by {strategy.Name}");
                        }
                    }
                }
            }
        });

        Run("OrchestratorBuilder generates valid Nebula Adaptive Orchestrator config with contiguous strategies 1..N", () =>
        {
            var paths = new NebulaPaths(repoRoot, engineRoot);
            var builder = new OrchestratorBuilder(paths);
            var settings = new NebulaSettings
            {
                Orchestrator = new OrchestratorSettings
                {
                    FailsThreshold = 2,
                    WindowSeconds = 45,
                    RetransThreshold = 2,
                    SendResetOnSilentDrop = true,
                    EnableUdpOrchestrator = true,
                    EnabledRecipes = ["alt11-sferum", "google-disorder", "hostfakesplit", "badseq-no-ts"]
                }
            };

            var compiled = builder.Build(settings);
            Assert(compiled.Arguments.Contains("--wf-tcp-in=80,443"), "Circular requires incoming TCP 80,443");
            Assert(compiled.Arguments.Any(a => a.EndsWith("zapret-auto.lua")), "Must load zapret-auto.lua");
            Assert(compiled.Arguments.Any(a => a.EndsWith("nebula-core.lua")), "Must load custom nebula-core.lua");
            Assert(compiled.Arguments.Any(a => a.Contains("nebula_orchestrator:fails=2:time=45:retrans=2") && a.Contains(":reset") && a.Contains("hostkey=nebula_hostkey")), "Nebula adaptive orchestrator detector params mismatch");

            for (int n = 1; n <= 4; n++)
                Assert(compiled.Arguments.Any(a => a.EndsWith($":strategy={n}")), $"Missing strategy={n} in circular chain");

            Assert(!compiled.Arguments.Any(a => a.EndsWith(":strategy=5")), "Unexpected strategy=5");

            // All referenced Lua files must exist on disk
            foreach (var arg in compiled.Arguments.Where(a => a.StartsWith("--lua-init=@")))
                Assert(File.Exists(arg["--lua-init=@".Length..]), $"Missing orchestrator lua: {arg}");
        });

        Run("OrchestratorBuilder parses structured [NEBULA-ORCH] domain events & legacy circular events", () =>
        {
            var nRot = OrchestratorBuilder.TryParseLogLine("[NEBULA-ORCH] ROTATE host=googlevideo.com from=1 to=3");
            Assert(nRot is { Kind: "rotate", Host: "googlevideo.com", StrategyNumber: 3 }, "Nebula rotate parse failed");
            var nLock = OrchestratorBuilder.TryParseLogLine("[NEBULA-ORCH] LOCK host=discord.com strategy=2");
            Assert(nLock is { Kind: "success", Host: "discord.com", StrategyNumber: 2 }, "Nebula lock parse failed");
            var rot = OrchestratorBuilder.TryParseLogLine("circular: rotate strategy to 3");
            Assert(rot is { Kind: "rotate", StrategyNumber: 3 }, "Rotation event parse failed");
            var rst = OrchestratorBuilder.TryParseLogLine("standard_failure_detector: sending RST to retransmitter");
            Assert(rst is { Kind: "reset" }, "Reset event parse failed");
        });

        Run("ScenarioProfiles apply all 4 Nebula scenarios cleanly & UI has zero bol-van branding leaks", () =>
        {
            var s = new NebulaSettings();
            foreach (var sc in ScenarioProfiles.All)
            {
                sc.Apply(s);
                Assert(s.ActiveScenarioId == sc.Id, $"Scenario {sc.Id} did not set ActiveScenarioId");
            }

            var paths = new NebulaPaths(repoRoot, engineRoot);
            var catalog = new StrategyCatalog(paths);
            foreach (var p in catalog.LoadAll())
                Assert(!p.Name.Contains("bol-van", StringComparison.OrdinalIgnoreCase), $"bol-van leak in preset name: {p.Name}");

            var readme = File.ReadAllText(Path.Combine(repoRoot, "README.md"));
            Assert(!readme.Contains("bol-van", StringComparison.OrdinalIgnoreCase), "README must not brand orchestrator as bol-van");
        });

        Run("BypassTuning overrides Fake TLS/QUIC blobs, scales repeats, and appends extra flags", () =>
        {
            var paths = new NebulaPaths(repoRoot, engineRoot);
            var catalog = new StrategyCatalog(paths);
            var v14 = catalog.LoadAll().First(s => s.Id == "nebula-universal-v14");
            var settings = new NebulaSettings
            {
                Tuning = new BypassTuningSettings
                {
                    TlsFakeBlob = "tls_awswaf",
                    QuicFakeBlob = "quic_lemana",
                    RepeatsProfile = RepeatsProfile.Aggressive,
                    EnableDebugLog = true,
                    ExtraArguments = "--ctrack-timeouts=60:300:60"
                }
            };

            var compiled = catalog.Compile(v14, settings);
            Assert(compiled.Arguments.Contains("--debug=1"), "Debug flag missing");
            Assert(compiled.Arguments.Contains("--ctrack-timeouts=60:300:60"), "Extra arg missing");
            Assert(compiled.Arguments.Any(a => a.Contains("blob=tls_awswaf")), "TLS blob override not applied");
            Assert(compiled.Arguments.Any(a => a.Contains("blob=quic_lemana")), "QUIC blob override not applied");
        });

        Run("GameFilter modes expand TCP/UDP ports accurately", () =>
        {
            var paths = new NebulaPaths(repoRoot, engineRoot);
            var catalog = new StrategyCatalog(paths);
            var alt11 = catalog.LoadAll().First(s => s.Id == "general-alt11");

            var disabled = catalog.Compile(alt11, new NebulaSettings { GameFilterMode = GameFilterMode.Disabled, YoutubeWsMode = YoutubeWsMode.Disabled });
            Assert(disabled.Arguments.Any(a => a.Contains(",12") && a.StartsWith("--wf-tcp-out=")), "Disabled mode should use port 12");

            var tcpOnly = catalog.Compile(alt11, new NebulaSettings { GameFilterMode = GameFilterMode.Tcp, GameFilterTcpPorts = "2000-5000", YoutubeWsMode = YoutubeWsMode.Disabled });
            Assert(tcpOnly.Arguments.Any(a => a.Contains("2000-5000") && a.StartsWith("--wf-tcp-out=")), "TCP mode should use custom range");
            Assert(tcpOnly.Arguments.Any(a => a.Contains(",12") && a.StartsWith("--wf-udp-out=")), "TCP-only mode should disable UDP game filter");
        });

        Run("YoutubeWs modes inject wssize Lua modules when enabled and omit when disabled", () =>
        {
            var paths = new NebulaPaths(repoRoot, engineRoot);
            var catalog = new StrategyCatalog(paths);
            var alt11 = catalog.LoadAll().First(s => s.Id == "general-alt11");

            var withWs = catalog.Compile(alt11, new NebulaSettings { YoutubeWsMode = YoutubeWsMode.WsFake });
            Assert(withWs.Arguments.Contains("--name=GooglevideoWS"), "WsFake should include GooglevideoWS profile");
            Assert(withWs.Arguments.Contains("--blob=gz:0x00000000"), "WsFake should inject gz blob");

            var noWs = catalog.Compile(alt11, new NebulaSettings { YoutubeWsMode = YoutubeWsMode.Disabled });
            Assert(!noWs.Arguments.Contains("--name=GooglevideoWS"), "Disabled YouTube WS should omit GooglevideoWS profile");
        });

        Run("DnsManagerService builds valid DNS wire packet and Windows 11 Native DoH netsh args", () =>
        {
            var pkt = DnsManagerService.BuildDnsQueryPacket("youtube.com", out ushort txId);
            Assert(pkt.Length > 20, "DNS packet too short");
            Assert(((pkt[0] << 8) | pkt[1]) == txId, "Transaction ID header mismatch");
            Assert(pkt[2] == 0x01 && pkt[5] == 0x01, "Standard RD=1 QDCOUNT=1 expected");

            var dohArgs = DnsManagerService.BuildNativeDohArgs("1.1.1.1", "https://cloudflare-dns.com/dns-query");
            Assert(dohArgs.Contains("encryption") && dohArgs.Contains("server=1.1.1.1") && dohArgs.Contains("autoupgrade=yes"), "Native DoH args mismatch");
            Assert(DnsManagerService.Providers.Count >= 8, "Expected 8+ DNS providers");
        });

        Run("Port range validator accepts valid ranges and rejects malformed inputs", () =>
        {
            Assert(StrategyCatalog.IsValidPortRange("1024-65535"), "Standard range should pass");
            Assert(StrategyCatalog.IsValidPortRange("1024-1934, 1936-65535"), "Multi-range should pass");
            Assert(!StrategyCatalog.IsValidPortRange("65536"), "Out of range should fail");
            Assert(!StrategyCatalog.IsValidPortRange("abc; calc.exe"), "Injection text should fail");
        });

        Run("DomainListsManager preserves service packs separately from manual custom domains", () =>
        {
            var temp = CreateTempDir();
            try
            {
                Directory.CreateDirectory(Path.Combine(temp, "lists"));
                var paths = new NebulaPaths(temp, temp);
                var mgr = new DomainListsManager(paths);

                mgr.SaveBypassDomains(["youtube", "ai"], "https://example.org/test\nmy-site.net\n# comment\nmy-site.net");
                var rawFile = File.ReadAllText(mgr.GeneralUserPath);
                Assert(rawFile.Contains("youtube.com") && rawFile.Contains("chatgpt.com") && rawFile.Contains("example.org"), "Domains missing");

                var manual = mgr.ReadCustomBypassDomains();
                Assert(manual.Contains("example.org") && manual.Contains("my-site.net") && !manual.Contains("youtube.com"), "Manual roundtrip failed");
            }
            finally { Directory.Delete(temp, recursive: true); }
        });

        Run("DomainListsManager switches IPSet modes (Loaded -> None -> Any -> Loaded)", () =>
        {
            var temp = CreateTempDir();
            try
            {
                var listsDir = Path.Combine(temp, "lists");
                Directory.CreateDirectory(listsDir);
                File.WriteAllText(Path.Combine(listsDir, "ipset-all.txt"), "1.1.1.0/24\n8.8.8.0/24\n104.16.0.0/13\n");

                var paths = new NebulaPaths(temp, temp);
                var mgr = new DomainListsManager(paths);

                Assert(mgr.DetectIpSetMode() == IpSetMode.Loaded, "Should start Loaded");
                Assert(mgr.SetIpSetMode(IpSetMode.None).Ok && mgr.DetectIpSetMode() == IpSetMode.None, "None failed");
                Assert(mgr.SetIpSetMode(IpSetMode.Any).Ok && mgr.DetectIpSetMode() == IpSetMode.Any, "Any failed");
                Assert(mgr.SetIpSetMode(IpSetMode.Loaded).Ok && mgr.CountIpSetEntries() == 3, "Restore failed");
            }
            finally { Directory.Delete(temp, recursive: true); }
        });

        Run("SystemToolsService isolates Nebula hosts block without touching foreign entries", () =>
        {
            var temp = CreateTempDir();
            try
            {
                var fakeHosts = Path.Combine(temp, "hosts");
                File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n192.168.1.5 nas.local\r\n");

                var save1 = SystemToolsService.SaveManagedHostsPins([new HostPinEntry("104.16.132.229", "example.com", "Test")], fakeHosts);
                Assert(save1.Ok, save1.Message);
                Assert(SystemToolsService.ReadManagedHostsPins(fakeHosts).Count == 1, "Pin readback failed");
                Assert(File.ReadAllText(fakeHosts).Contains("192.168.1.5 nas.local"), "Foreign entry lost");
            }
            finally { Directory.Delete(temp, recursive: true); }
        });

        Run("EnvironmentAuditor parses Chromium Secure DoH and Firefox TRR accurately", () =>
        {
            Assert(EnvironmentAuditor.ParseChromiumSecureDoh("""{"dns_over_https":{"mode":"secure"}}"""), "Secure mode");
            Assert(!EnvironmentAuditor.ParseChromiumSecureDoh("""{"dns_over_https":{"mode":"automatic"}}"""), "Automatic mode");
            Assert(EnvironmentAuditor.ParseFirefoxTrrEnabled("""user_pref("network.trr.mode", 3);"""), "Firefox TRR 3");
        });

        Run("SettingsStore saves and loads NebulaSettings including Orchestrator & Tuning", () =>
        {
            var temp = CreateTempDir();
            try
            {
                var store = new SettingsStore(Path.Combine(temp, "nebula.json"));
                var orig = new NebulaSettings
                {
                    LaunchMode = LaunchMode.SmartOrchestrator,
                    SelectedStrategyId = "nebula-universal-v14",
                    Orchestrator = new OrchestratorSettings { FailsThreshold = 4, WindowSeconds = 90, RetransThreshold = 2 },
                    Tuning = new BypassTuningSettings { TlsFakeBlob = "tls_4pda", RepeatsProfile = RepeatsProfile.Aggressive }
                };
                store.Save(orig);
                var loaded = store.Load();
                Assert(loaded.LaunchMode == LaunchMode.SmartOrchestrator, "LaunchMode");
                Assert(loaded.Orchestrator.FailsThreshold == 4 && loaded.Orchestrator.WindowSeconds == 90, "Orchestrator");
                Assert(loaded.Tuning.TlsFakeBlob == "tls_4pda" && loaded.Tuning.RepeatsProfile == RepeatsProfile.Aggressive, "Tuning");
            }
            finally { Directory.Delete(temp, recursive: true); }
        });

        Console.WriteLine();
        Console.WriteLine($"TOTAL: {_passed + _failed} | PASSED: {_passed} | FAILED: {_failed}");
        return _failed == 0 ? 0 : 1;
    }

    private static void Run(string name, Action body)
    {
        try
        {
            body();
            _passed++;
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine($"[FAIL] {name}: {ex.Message}");
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private static string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "nebula-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Nebula.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate Nebula.sln");
    }
}
