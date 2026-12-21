using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;
using Nebula.Core.Diagnostics;
using Nebula.Core.Engine;
using Nebula.Core.Models;
using Nebula.Core.SystemTools;
using Nebula.Core.Telegram;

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

        Run("SettingsStore saves and loads NebulaSettings including Orchestrator, Tuning & TelegramProxy", () =>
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
                    Tuning = new BypassTuningSettings { TlsFakeBlob = "tls_4pda", RepeatsProfile = RepeatsProfile.Aggressive },
                    TelegramProxy = new TelegramProxySettings
                    {
                        Port = 1445,
                        AllowLanAccess = true,
                        Secret = "0123456789abcdef0123456789abcdef",
                        PoolSize = 6,
                        DcRedirects = TelegramProxySettings.MediaFixDc4Only,
                        FrontingSni = "sprinthost.ru",
                        AutoStartWithApp = true
                    }
                };
                store.Save(orig);
                var loaded = store.Load();
                Assert(loaded.LaunchMode == LaunchMode.SmartOrchestrator, "LaunchMode");
                Assert(loaded.Orchestrator.FailsThreshold == 4 && loaded.Orchestrator.WindowSeconds == 90, "Orchestrator");
                Assert(loaded.Tuning.TlsFakeBlob == "tls_4pda" && loaded.Tuning.RepeatsProfile == RepeatsProfile.Aggressive, "Tuning");
                Assert(loaded.TelegramProxy.Port == 1445 && loaded.TelegramProxy.AllowLanAccess && loaded.TelegramProxy.AutoStartWithApp, "TelegramProxy");
                Assert(loaded.TelegramProxy.Secret == "0123456789abcdef0123456789abcdef", "TelegramProxy Secret");
            }
            finally { Directory.Delete(temp, recursive: true); }
        });

        Run("AesCtrStream matches NIST SP 800-38A AES-256-CTR test vector & streaming chunk invariance", () =>
        {
            // NIST SP 800-38A F.5.5 CTR-AES256.Encrypt
            var key = Convert.FromHexString("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
            var iv = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
            var pt = Convert.FromHexString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
            var expected = Convert.FromHexString("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5");

            using var enc = new AesCtrStream(key, iv);
            var ct = enc.Transform(pt);
            Assert(ct.AsSpan().SequenceEqual(expected), "NIST AES-256-CTR vector mismatch");

            // Chunk-by-chunk decryption must match single-shot decryption
            using var dec = new AesCtrStream(key, iv);
            var outBuf = new byte[ct.Length];
            dec.Transform(ct.AsSpan(0, 7), outBuf.AsSpan(0, 7));
            dec.Transform(ct.AsSpan(7, 13), outBuf.AsSpan(7, 13));
            dec.Transform(ct.AsSpan(20), outBuf.AsSpan(20));
            Assert(outBuf.AsSpan().SequenceEqual(pt), "Chunked AES-256-CTR roundtrip failed");
        });

        Run("MtProtoProtocol parses obfuscated2 handshakes (normal/media/test DC), rejects wrong secret, and generates valid relay init", () =>
        {
            var secretHex = "00112233445566778899aabbccddeeff";
            Assert(MtProtoProtocol.TryParseSecret(secretHex, out var secret), "Secret parse failed");

            // Build valid client obfuscated2 handshake for DC4 media (-4) with Padded Intermediate (0xDDDDDDDD)
            var clientInit = BuildTestClientHandshake(secret, MtProtoProtocol.ProtoTagSecure, dcIdx: -4);
            var parsed = MtProtoProtocol.TryParseClientHandshake(clientInit, secret);
            Assert(parsed is not null, "Handshake parse returned null");
            Assert(parsed!.DcId == 4 && parsed.IsMedia && !parsed.IsTestDc && parsed.ProtoInt == MtProtoProtocol.ProtoPaddedIntermediate, "Parsed DC4 media mismatch");

            // Wrong secret must fail
            var badSecret = Convert.FromHexString("ffeeddccbbaa99887766554433221100");
            Assert(MtProtoProtocol.TryParseClientHandshake(clientInit, badSecret) is null, "Wrong secret should be rejected");

            // Test DC (+10002)
            var testDcInit = BuildTestClientHandshake(secret, MtProtoProtocol.ProtoTagAbridged, dcIdx: 10002);
            var parsedTest = MtProtoProtocol.TryParseClientHandshake(testDcInit, secret);
            Assert(parsedTest is { DcId: 2, IsMedia: false, IsTestDc: true, ProtoInt: MtProtoProtocol.ProtoAbridged }, "Test DC parse failed");

            // Relay init verification
            var relayInit = MtProtoProtocol.GenerateRelayInit(MtProtoProtocol.ProtoTagIntermediate, -2);
            Assert(relayInit.Length == 64, "Relay init must be 64 bytes");
            using var verifyRelay = new AesCtrStream(relayInit.AsSpan(8, 32), relayInit.AsSpan(40, 16));
            var decRelay = verifyRelay.Transform(relayInit);
            Assert(decRelay.AsSpan(56, 4).SequenceEqual(MtProtoProtocol.ProtoTagIntermediate), "Relay proto tag mismatch");
            Assert(BinaryPrimitives.ReadInt16LittleEndian(decRelay.AsSpan(60, 2)) == -2, "Relay dcIdx mismatch");

            // Proxy link + CF domain decoding
            var link = MtProtoProtocol.BuildTelegramProxyLink("127.0.0.1", 1443, secretHex);
            Assert(link == $"tg://proxy?server=127.0.0.1&port=1443&secret=dd{secretHex}", $"Unexpected proxy link: {link}");
            Assert(MtProtoProtocol.DefaultCfProxyDomains.Count >= 10 && MtProtoProtocol.DefaultCfProxyDomains.All(d => d.EndsWith(".co.uk")), "CF domain decode failed");
        });

        Run("MtProtoMsgSplitter frames Abridged and Intermediate streams across fragmented TCP reads", () =>
        {
            // Intermediate: 2 packets back-to-back (len=8 and len=12), delivered in awkward 5-byte chunks
            var p1 = new byte[12];
            BinaryPrimitives.WriteInt32LittleEndian(p1.AsSpan(0, 4), 8);
            var p2 = new byte[16];
            BinaryPrimitives.WriteInt32LittleEndian(p2.AsSpan(0, 4), 12);
            var combined = p1.Concat(p2).ToArray();

            var splitter = new MtProtoMsgSplitter(MtProtoProtocol.ProtoIntermediate);
            var emitted = new List<byte[]>();
            for (int i = 0; i < combined.Length; i += 5)
            {
                int len = Math.Min(5, combined.Length - i);
                emitted.AddRange(splitter.Split(combined.AsSpan(i, len), combined.AsSpan(i, len)));
            }

            Assert(emitted.Count == 2 && emitted[0].Length == 12 && emitted[1].Length == 16, $"Intermediate split mismatch: count={emitted.Count}");

            // Abridged: 1-byte header (words=2 => 8 bytes payload => 9 bytes total) + extended 0x7F header (words=128 => 512 bytes => 516 total)
            var ab1 = new byte[9];
            ab1[0] = 2;
            var ab2 = new byte[516];
            ab2[0] = 0x7F;
            ab2[1] = 128;
            var abAll = ab1.Concat(ab2).ToArray();

            var abSplitter = new MtProtoMsgSplitter(MtProtoProtocol.ProtoAbridged);
            var abEmitted = abSplitter.Split(abAll, abAll);
            Assert(abEmitted.Count == 2 && abEmitted[0].Length == 9 && abEmitted[1].Length == 516, "Abridged split mismatch");
        });

        Run("TgWsProxyService starts, binds localhost port, rejects invalid handshake cleanly, and stops", () =>
        {
            using var svc = new TgWsProxyService();
            int freePort = FindFreeTcpPort();
            var cfg = new TelegramProxySettings
            {
                Port = freePort,
                AllowLanAccess = false,
                Secret = MtProtoProtocol.GenerateRandomSecretHex(),
                PoolSize = 0, // skip external warmup in offline unit test
                EnableCfProxyFallback = false
            };

            var (ok, msg) = svc.StartAsync(cfg).GetAwaiter().GetResult();
            Assert(ok, $"TgWsProxyService start failed: {msg}");
            Assert(svc.CurrentStatus.State == TgProxyState.Running && svc.CurrentStatus.ListenPort == freePort, "Unexpected running status");

            // Send invalid 64-byte handshake and verify badHandshakes increments without crashing server
            using (var tcp = new TcpClient())
            {
                tcp.Connect("127.0.0.1", freePort);
                var garbage = new byte[64];
                RandomNumberGenerator.Fill(garbage);
                tcp.GetStream().Write(garbage);
            }

            // Wait briefly for server handler to count bad handshake
            var deadline = DateTime.UtcNow.AddSeconds(3);
            while (svc.CurrentStatus.BadHandshakes == 0 && DateTime.UtcNow < deadline)
                Thread.Sleep(50);

            Assert(svc.CurrentStatus.TotalConnections >= 1 && svc.CurrentStatus.BadHandshakes >= 1, "Bad handshake not recorded");

            svc.StopAsync().GetAwaiter().GetResult();
            Assert(svc.CurrentStatus.State == TgProxyState.Stopped, "Service did not stop cleanly");
        });

        Run("Nebula.App.csproj excludes engine binaries from PublishSingleFile & all core binaries exist", () =>
        {
            var csproj = File.ReadAllText(Path.Combine(repoRoot, "src", "Nebula.App", "Nebula.App.csproj"));
            Assert(csproj.Contains("<ExcludeFromSingleFile>true</ExcludeFromSingleFile>"),
                "engine/**/* MUST have ExcludeFromSingleFile=true so PublishSingleFile does not swallow winws2.exe/cygwin1.dll/WinDivert.dll");

            foreach (var bin in new[] { "winws2.exe", "cygwin1.dll", "WinDivert.dll", "WinDivert64.sys" })
                Assert(File.Exists(Path.Combine(engineRoot, "bin", bin)), $"Missing engine binary: {bin}");
        });

        Run("No profile across Orchestrator or ALL 32 presets combines --hostlist and --ipset in the same --new section (AND-bug guard)", () =>
        {
            var paths = new NebulaPaths(repoRoot, engineRoot);
            var settings = new NebulaSettings
            {
                GameFilterMode = GameFilterMode.All,
                YoutubeWsMode = YoutubeWsMode.WsDisorder
            };

            var orchCompiled = new OrchestratorBuilder(paths).Build(settings);
            AssertNoCombinedHostlistAndIpset("SmartOrchestrator", orchCompiled.Arguments);
            Assert(orchCompiled.Arguments.Contains("--name=Nebula Smart Domain TCP"), "Missing Domain TCP profile");
            Assert(orchCompiled.Arguments.Contains("--name=Nebula Smart IP TCP"), "Missing IP TCP profile");
            Assert(orchCompiled.Arguments.Contains("--name=Nebula Smart Domain QUIC"), "Missing Domain QUIC profile");
            Assert(orchCompiled.Arguments.Contains("--name=Nebula Smart IP QUIC"), "Missing IP QUIC profile");

            var catalog = new StrategyCatalog(paths);
            foreach (var preset in catalog.LoadAll())
            {
                var compiled = catalog.Compile(preset, settings);
                AssertNoCombinedHostlistAndIpset(preset.Name, compiled.Arguments);
            }

            var listGeneral = File.ReadAllText(Path.Combine(engineRoot, "lists", "list-general.txt"));
            foreach (var requiredDomain in new[] { "soundcloud.com", "sndcdn.com", "soundcloud.cloud", "roblox.com", "rbxcdn.com", "cloudfront.net", "fastly.net" })
                Assert(listGeneral.Contains(requiredDomain, StringComparison.OrdinalIgnoreCase), $"Missing {requiredDomain} in list-general.txt");
        });

        Run("QrCodeEncoder produces valid ISO 18004 matrix with finder patterns for tg://proxy LAN link", () =>
        {
            var link = "tg://proxy?server=192.168.1.42&port=1443&secret=dd0123456789abcdef0123456789abcdef";
            var m = QrCodeEncoder.Encode(link);
            int size = m.GetLength(0);
            Assert(size == m.GetLength(1) && size >= 33 && (size - 17) % 4 == 0, $"Invalid QR size: {size}");
            // Verify top-left, top-right, bottom-left 7x7 finder corners & center dark modules
            Assert(m[0, 0] && m[6, 0] && m[0, 6] && m[3, 3] && !m[1, 1], "Top-left finder pattern mismatch");
            Assert(m[size - 1, 0] && m[size - 7, 0] && m[size - 4, 3], "Top-right finder pattern mismatch");
            Assert(m[0, size - 1] && m[0, size - 7] && m[3, size - 4], "Bottom-left finder pattern mismatch");
            Assert(m[8, size - 8], "Fixed dark module missing");
        });

        Run("UpdateService parses GitHub release JSON, compares SemVer, and extracts SHA-256 digest", () =>
        {
            const string sampleJson = """
            {
              "tag_name": "v2.5.0",
              "html_url": "https://github.com/gamma228/nebula-zapret/releases/tag/v2.5.0",
              "body": "Release notes",
              "assets": [
                {
                  "name": "Nebula-2.5.0-win-x64.zip",
                  "size": 72500000,
                  "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  "browser_download_url": "https://github.com/gamma228/nebula-zapret/releases/download/v2.5.0/Nebula-2.5.0-win-x64.zip"
                }
              ]
            }
            """;
            var rel = UpdateService.ParseReleaseJson(sampleJson, new Version(2, 4, 0));
            Assert(rel is not null && rel.IsNewerThanCurrent && rel.Version == new Version(2, 5, 0), "Newer release check failed");
            Assert(rel!.ExpectedSha256 == new string('a', 64), "SHA-256 digest extraction failed");

            var same = UpdateService.ParseReleaseJson(sampleJson, new Version(2, 5, 0));
            Assert(same is not null && !same.IsNewerThanCurrent, "Same version should not be flagged newer");
        });

        Run("DomainSnifferService extracts SNI from winws2 logs & parses RU/EN ipconfig /displaydns", () =>
        {
            var fromLog = DomainSnifferService.ExtractDomainsFromLogLine("[NEBULA-ORCH] ROTATE host=tr.rbxcdn.com from=1 to=2 hostname=cf-hls-media.sndcdn.com");
            Assert(fromLog.Contains("tr.rbxcdn.com") && fromLog.Contains("cf-hls-media.sndcdn.com"), "Log SNI extraction failed");

            const string dnsSample = """
                Имя записи. . . . . . . . . . . . : a-v2.sndcdn.com
                Record Name . . . . . . . . . . . : assetdelivery.roblox.com
                Record Name . . . . . . . . . . . : telemetry.microsoft.com
                """;
            var parsed = DomainSnifferService.ParseDisplayDnsOutput(dnsSample);
            Assert(parsed.Contains("a-v2.sndcdn.com") && parsed.Contains("assetdelivery.roblox.com"), "DNS cache parsing failed");
            Assert(!parsed.Contains("telemetry.microsoft.com"), "Noise domain should be filtered out");
        });

        Run("ProfileShareCodec roundtrips NEBULA1 share code without leaking personal Telegram Secret", () =>
        {
            var orig = new NebulaSettings
            {
                LaunchMode = LaunchMode.Preset,
                SelectedStrategyId = "general-alt11",
                GameFilterMode = GameFilterMode.Udp,
                YoutubeWsMode = YoutubeWsMode.WsDisorder2,
                TelegramProxy = new TelegramProxySettings { Secret = "deadbeefdeadbeefdeadbeefdeadbeef" }
            };

            var code = ProfileShareCodec.Encode(orig, "example-game.net\nsndcdn.com");
            Assert(code.StartsWith("NEBULA1:"), "Share code prefix mismatch");
            Assert(!code.Contains("deadbeef", StringComparison.OrdinalIgnoreCase), "Telegram secret must never appear in share code");

            Assert(ProfileShareCodec.TryDecode(code, out var decoded, out var err) && decoded is not null, $"Decode failed: {err}");
            Assert(decoded!.SelectedStrategyId == "general-alt11" && decoded.GameFilterMode == GameFilterMode.Udp && decoded.YoutubeWsMode == YoutubeWsMode.WsDisorder2, "Decoded fields mismatch");
            Assert(decoded.CustomBypassDomains.Contains("example-game.net"), "Decoded custom domains missing");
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

    private static byte[] BuildTestClientHandshake(byte[] secret, byte[] protoTag, short dcIdx)
    {
        var init = new byte[64];
        RandomNumberGenerator.Fill(init);
        init[0] = 0x42; // non-reserved

        var prekey = init.AsSpan(8, 32);
        var iv = init.AsSpan(40, 16);
        Span<byte> keyInput = stackalloc byte[48];
        prekey.CopyTo(keyInput);
        secret.CopyTo(keyInput[32..]);
        var key = SHA256.HashData(keyInput);

        Span<byte> tailPlain = stackalloc byte[8];
        protoTag.CopyTo(tailPlain);
        BinaryPrimitives.WriteInt16LittleEndian(tailPlain.Slice(4, 2), dcIdx);
        tailPlain[6] = 0x11;
        tailPlain[7] = 0x22;

        using var ctr = new AesCtrStream(key, iv);
        var encFull = ctr.Transform(init);
        for (int i = 0; i < 8; i++)
        {
            byte ks = (byte)(encFull[56 + i] ^ init[56 + i]);
            init[56 + i] = (byte)(tailPlain[i] ^ ks);
        }

        return init;
    }

    private static void AssertNoCombinedHostlistAndIpset(string name, IReadOnlyList<string> args)
    {
        bool hasHostlist = false;
        bool hasIpset = false;
        string currentProfile = "(header)";

        void Flush()
        {
            Assert(!(hasHostlist && hasIpset),
                $"Profile '{currentProfile}' in '{name}' combines --hostlist and --ipset (winws2 treats this as AND, dropping IPSet/CDN traffic!)");
            hasHostlist = false;
            hasIpset = false;
            currentProfile = "(unnamed)";
        }

        foreach (var arg in args)
        {
            if (arg == "--new")
            {
                Flush();
                continue;
            }
            if (arg.StartsWith("--name=", StringComparison.Ordinal))
                currentProfile = arg["--name=".Length..];
            else if (arg.StartsWith("--hostlist=", StringComparison.Ordinal) || arg.StartsWith("--hostlist-domains=", StringComparison.Ordinal))
                hasHostlist = true;
            else if (arg.StartsWith("--ipset=", StringComparison.Ordinal))
                hasIpset = true;
        }

        Flush();
    }

    private static int FindFreeTcpPort()
    {
        using var l = new TcpListener(System.Net.IPAddress.Loopback, 0);
        l.Start();
        return ((System.Net.IPEndPoint)l.LocalEndpoint).Port;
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
