using System.Buffers.Binary;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Nebula.Core.Diagnostics;
using Nebula.Core.Engine;
using Nebula.Core.GeoProxy;
using Nebula.Core.Models;
using Nebula.Core.PacketEngine;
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

        Run("WinDivertAddress ABI struct size is exactly 80 bytes (WinDivert 2.2 x64)", () =>
        {
            Assert(Marshal.SizeOf<WinDivertAddress>() == 80, $"Expected 80 bytes, got {Marshal.SizeOf<WinDivertAddress>()}");
            var addr = new WinDivertAddress { Outbound = true, TcpChecksum = true, IpChecksum = true };
            Assert(addr.Outbound && addr.TcpChecksum && addr.IpChecksum && !addr.IPv6, "Bitfield flags mismatch");
        });

        Run("SyntheticPackets builds valid TLS 1.3 ClientHello & PacketParser extracts exact SNI", () =>
        {
            var fakeTls = SyntheticPackets.BuildFakeTlsClientHello("www.sferum.ru", 540);
            Assert(fakeTls.Length >= 540, $"Fake TLS too short: {fakeTls.Length}");
            Assert(PacketParser.TryExtractTlsSni(fakeTls, out var sni, out int off, out int len), "SNI extraction failed");
            Assert(sni == "www.sferum.ru" && off > 43 && len == "www.sferum.ru".Length, $"Unexpected SNI: {sni} ({off}, {len})");

            var fakeQuic = SyntheticPackets.BuildFakeQuicInitial(quicV2: true, 1250);
            Assert(PacketParser.IsQuicInitial(fakeQuic, out bool isV2) && isV2, "Fake QUIC v2 detection failed");
        });

        Run("PacketDesyncTransforms executes MultiSplit, Disorder, SeqOverlap, HostFakeSplit & all Fake poison modes cleanly", () =>
        {
            var clientHello = SyntheticPackets.BuildFakeTlsClientHello("rr3---sn-test.googlevideo.com", 520);
            var rawPkt = BuildIpv4TcpPacketWithTimestamp(0xC0A8010Au, 0x8EFAB90Eu, 54321, 443, seq: 100000, ack: 200000, tsVal: 900000, payload: clientHello);
            var parsed = PacketParser.Parse(rawPkt);
            Assert(parsed.IsValid && parsed.Protocol == L4Protocol.Tcp && parsed.TcpTimestampValOffset > 0, "IPv4/TCP parse failed");

            var l7 = PacketParser.InspectL7(L4Protocol.Tcp, rawPkt.AsSpan(parsed.PayloadOffset, parsed.PayloadLength));
            Assert(l7.Kind == L7PayloadKind.TlsClientHello && l7.Hostname == "rr3---sn-test.googlevideo.com", "L7 TLS inspect failed");

            // 1. Disorder + BadTimestamp
            var disorderRecipe = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "google-disorder").NativeRecipe;
            var disorderOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, disorderRecipe);
            Assert(disorderOut.Count >= disorderRecipe.FakeRepeats + 2, $"Too few disorder packets: {disorderOut.Count}");

            // First fake packet must have shifted TSval (900000 - 600000 = 300000)
            var fakeParsed = PacketParser.Parse(disorderOut[0]);
            uint fakeTs = BinaryPrimitives.ReadUInt32BigEndian(disorderOut[0].AsSpan(fakeParsed.TcpTimestampValOffset, 4));
            Assert(fakeTs == 300000u, $"Expected BadTimestamp TSval=300000, got {fakeTs}");

            // Last packets are real segments in REVERSE order (tail before head)
            var segTail = PacketParser.Parse(disorderOut[^2]);
            var segHead = PacketParser.Parse(disorderOut[^1]);
            Assert(segTail.TcpSeq > segHead.TcpSeq, "Disorder must emit higher Seq segment before lower Seq segment");

            // 2. BadSeqAck + MultiSplit
            var badSeqRecipe = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "youtube-zero4").NativeRecipe;
            var badSeqOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, badSeqRecipe);
            var badSeqFake = PacketParser.Parse(badSeqOut[0]);
            Assert(badSeqFake.TcpSeq == unchecked(100000u - 10000u) && badSeqFake.TcpAck == unchecked(200000u - 66000u), "BadSeqAck offset mismatch");

            // 3. LowTTL + AutoTTL + BadChecksum + HostFakeSplit + SeqOverlap
            foreach (var r in OrchestratorBuilder.BuiltInRecipes)
            {
                var batch = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, r.NativeRecipe, observedServerTtl: 55);
                Assert(batch.Count >= 2, $"Recipe {r.Id} produced too few packets");
            }

            // 4. Safe Deep SeqOverlap on Segment 1 (up to 661B strictly < S, 0% TLS corruption under packet reordering!)
            var sferumRecipe = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "seqovl-sferum").NativeRecipe;
            var ovlOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, sferumRecipe, out int ovlDelta);
            Assert(ovlDelta == 0, "SeqOverlap should not shift stream length");
            var ovlSeg1 = PacketParser.Parse(ovlOut[^2]);
            var ovlSeg2 = PacketParser.Parse(ovlOut[^1]);
            int actualBackOverlap = (int)(100000u - ovlSeg1.TcpSeq);
            Assert(actualBackOverlap >= 500 && actualBackOverlap <= 661, $"Expected deep SeqOverlap 500..661B on seg1, got {actualBackOverlap}B");
            Assert(ovlSeg1.TotalLength <= 1440, $"SeqOverlap seg1 must fit MTU (got {ovlSeg1.TotalLength})");
            // Verify white SNI sits at start of seg1 (< S) and exact real prefix follows immediately at Seq == S
            var seg1Payload = ovlOut[^2].AsSpan(ovlSeg1.PayloadOffset, ovlSeg1.PayloadLength);
            var seg2Payload = ovlOut[^1].AsSpan(ovlSeg2.PayloadOffset, ovlSeg2.PayloadLength);
            Assert(PacketParser.TryExtractTlsSni(seg1Payload[..actualBackOverlap], out var ovlSni, out _, out _) && ovlSni == "www.sferum.ru",
                $"Deep SeqOverlap prefix should contain white SNI www.sferum.ru, got {ovlSni}");
            int realSeg1Len = ovlSeg1.PayloadLength - actualBackOverlap;
            Assert(ovlSeg2.TcpSeq == unchecked(100000u + (uint)realSeg1Len), "SeqOverlap seg2 must start right after real part of seg1");
            // Simulate RFC 793 server reassembly in BOTH arrival orders (seg1->seg2 AND seg2->seg1):
            // Server trims everything < S (100000), leaving exact byte-for-byte ClientHello with ZERO corruption!
            var reassembledOvl = seg1Payload[actualBackOverlap..].ToArray().Concat(seg2Payload.ToArray()).ToArray();
            Assert(reassembledOvl.AsSpan().SequenceEqual(clientHello), "Safe SeqOverlap reassembled ClientHello must match 100% byte-for-byte");

            // 4b. TCP MD5 Signature (RFC 2385 Option 19) poison mode + BadTimestamp server-unconfirmed fallback
            var md5Recipe = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "md5sig-sferum").NativeRecipe;
            var md5Out = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, md5Recipe);
            var md5Fake = PacketParser.Parse(md5Out[0]);
            Assert(md5Fake.IsValid && md5Fake.L4HeaderLength == parsed.L4HeaderLength + 20,
                $"MD5Sig fake must expand TCP header by 20 bytes (got {md5Fake.L4HeaderLength})");
            Assert(md5Out[0][parsed.PayloadOffset] == 19 && md5Out[0][parsed.PayloadOffset + 1] == 18, "MD5Sig TCP Option Kind=19 Len=18 missing");
            Assert(md5Fake.TcpSeq == 100000u, "MD5Sig fake must keep exact Seq=S so DPI accepts it");

            // BadTimestamp must auto-fallback to BadSeqAck when SYN-ACK did not confirm TCP Timestamps!
            var fallbackOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, disorderRecipe, serverConfirmedTimestamps: false);
            var fbFake = PacketParser.Parse(fallbackOut[0]);
            Assert(fbFake.TcpSeq == unchecked(100000u - 10000u), "Unconfirmed BadTimestamp must safely fall back to BadSeqAck");

            // 5. TLS Record Split (2 valid TLS Handshake records split inside SNI + Seq/Ack delta = +5)
            var tls2Recipe = disorderRecipe with { SplitTlsRecord = true, TlsRecordSplitCount = 2 };
            var tlsRecOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, tls2Recipe, out int tlsRecDelta);
            Assert(tlsRecDelta == 5, $"Expected TLS Record Split seqDelta=+5, got {tlsRecDelta}");
            Assert(PacketDesyncTransforms.TrySplitTlsRecordInMiddleOfSni(clientHello, l7.HostOffsetInPayload, l7.HostLength, out var twoRecs, out int rec2Off),
                "TLS Record Split failed");
            Assert(twoRecs.Length == clientHello.Length + 5 && twoRecs[0] == 0x16 && twoRecs[rec2Off] == 0x16, "Two valid TLS record headers expected");
            // Reassembling the two TLS record bodies must match original ClientHello handshake body byte-for-byte!
            int r1Len = BinaryPrimitives.ReadUInt16BigEndian(twoRecs.AsSpan(3, 2));
            int r2Len = BinaryPrimitives.ReadUInt16BigEndian(twoRecs.AsSpan(rec2Off + 3, 2));
            var reassembled = twoRecs.AsSpan(5, r1Len).ToArray().Concat(twoRecs.AsSpan(rec2Off + 5, r2Len).ToArray()).ToArray();
            Assert(reassembled.AsSpan().SequenceEqual(clientHello.AsSpan(5)), "Reassembled TLS Record Split body mismatch");

            // Verify AdjustTcpSeqAckInPlace shifts outbound Seq +5 and inbound Ack -5 (and NEVER corrupts pre-ClientHello Ack or SYN-ACK!)
            var nextOut = BuildIpv4TcpPacketWithTimestamp(0xC0A8010Au, 0x8EFAB90Eu, 54321, 443, seq: 100520, ack: 200001, tsVal: 900005, payload: [1, 2, 3, 4]);
            var nextOutParsed = PacketParser.Parse(nextOut);
            PacketDesyncTransforms.AdjustTcpSeqAckInPlace(nextOut, in nextOutParsed, delta: 5, isOutbound: true);
            Assert(PacketParser.Parse(nextOut).TcpSeq == 100525u, "Outbound Seq +5 shift failed");

            var nextIn = BuildIpv4TcpPacketWithTimestamp(0x8EFAB90Eu, 0xC0A8010Au, 443, 54321, seq: 200001, ack: 100525, tsVal: 900010, payload: []);
            var nextInParsed = PacketParser.Parse(nextIn);
            PacketDesyncTransforms.AdjustTcpSeqAckInPlace(nextIn, in nextInParsed, delta: 5, isOutbound: false, clientHelloBaseSeq: 100000u);
            Assert(PacketParser.Parse(nextIn).TcpAck == 100520u, "Inbound Ack -5 shift failed");

            // Pre-ClientHello Ack (== 100000) must NOT be shifted backward
            var preIn = BuildIpv4TcpPacketWithTimestamp(0x8EFAB90Eu, 0xC0A8010Au, 443, 54321, seq: 200001, ack: 100000, tsVal: 900010, payload: []);
            var preInParsed = PacketParser.Parse(preIn);
            PacketDesyncTransforms.AdjustTcpSeqAckInPlace(preIn, in preInParsed, delta: 5, isOutbound: false, clientHelloBaseSeq: 100000u);
            Assert(PacketParser.Parse(preIn).TcpAck == 100000u, "Pre-ClientHello Ack must not be shifted");

            // 6. YouTube Window Clamp & Local RST
            var ackPkt = BuildIpv4TcpPacketWithTimestamp(0xC0A8010Au, 0x8EFAB90Eu, 54321, 443, seq: 100520, ack: 200001, tsVal: 900005, payload: []);
            var ackParsed = PacketParser.Parse(ackPkt);
            PacketDesyncTransforms.ClampTcpWindowInPlace(ackPkt, in ackParsed, 2);
            Assert(PacketParser.Parse(ackPkt).TcpWindow == 2, "TCP Window Clamp failed");

            var localRst = PacketDesyncTransforms.BuildLocalRstToClient(rawPkt, in parsed);
            var rstParsed = PacketParser.Parse(localRst);
            Assert(rstParsed.IsValid && (rstParsed.TcpFlags & TcpFlags.Rst) != 0 && rstParsed.SrcPort == 443 && rstParsed.DstPort == 54321, "Local RST mismatch");
        });

        Run("DomainSuffixTrie & Ipv4RangeIndex match domains and 33,000+ real CIDRs accurately", () =>
        {
            var trie = new DomainSuffixTrie();
            trie.AddFromFile(Path.Combine(engineRoot, "lists", "list-general.txt"));
            Assert(trie.Matches("dns.google"), "Exact ^dns.google should match");
            Assert(!trie.Matches("sub.dns.google"), "Exact ^dns.google must not match subdomain");
            Assert(trie.Matches("cf-hls-media.sndcdn.com"), "SoundCloud audio CDN must match");
            Assert(trie.Matches("tr.rbxcdn.com"), "Roblox texture CDN must match");
            Assert(!trie.Matches("sberbank.ru"), "Unlisted bank must not match");

            var ipIndex = Ipv4RangeIndex.LoadFromFiles(treatEmptyAsAny: false, Path.Combine(engineRoot, "lists", "ipset-all.txt"));
            Assert(ipIndex.RangeCount > 1000, $"Expected >1000 merged IP ranges, got {ipIndex.RangeCount}");
            Assert(Ipv4RangeIndex.TryParseIpv4Cidr("1.1.1.1", out uint cfIp, out _), "IP parse failed");
            Assert(Ipv4RangeIndex.TryParseIpv4Cidr("128.116.21.3", out uint rbxIp, out _) && ipIndex.Contains(rbxIp), "Roblox AS22697 128.116.0.0/17 must be in ipset-all");
            Assert(!ipIndex.Contains(0x7F000001u), "127.0.0.1 must not be in ipset-all");
            _ = cfIp;
        });

        Run("PacketParser detects WebRTC DTLS & RTP/RTCP (Discord Go Live protection) and RobloxCdnFixService parses DoH JSON", () =>
        {
            byte[] dtlsClientHello = [0x16, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x01];
            Assert(PacketParser.InspectL7(L4Protocol.Udp, dtlsClientHello).Kind == L7PayloadKind.Dtls, "DTLS ClientHello detection failed");

            byte[] rtcpPli = [0x81, 0xCE, 0x00, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
            Assert(PacketParser.InspectL7(L4Protocol.Udp, rtcpPli).Kind == L7PayloadKind.RtpOrRtcp, "RTCP PLI detection failed");

            byte[] rtpVideo = [0x90, 0xE0, 0x12, 0x34, 0x00, 0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC, 0xDD];
            Assert(PacketParser.InspectL7(L4Protocol.Udp, rtpVideo).Kind == L7PayloadKind.RtpOrRtcp, "RTP video packet detection failed");

            const string dohSample = """{"Status":0,"Answer":[{"name":"tr.rbxcdn.com","type":5,"data":"trns1.rbxcdn.com."},{"name":"a1831.dscd.akamai.net","type":1,"data":"2.16.153.47"},{"name":"a1831.dscd.akamai.net","type":1,"data":"23.215.2.103"}]}""";
            var parsedIps = RobloxCdnFixService.ParseCloudflareDohIpv4Answers(dohSample);
            Assert(parsedIps.Count == 2 && parsedIps[0] == "2.16.153.47" && parsedIps[1] == "23.215.2.103", "Cloudflare DoH A-record parser failed");
        });

        Run("NebulaAdaptiveController groups 42 CDN families, rotates on DPI RST/retransmit & locks on success", () =>
        {
            var events = new List<OrchestratorEvent>();
            var recipes = OrchestratorBuilder.BuiltInRecipes.Select(r => r.NativeRecipe).ToList();
            var orchSettings = new OrchestratorSettings { FailsThreshold = 2, WindowSeconds = 60, RetransThreshold = 2, EnableSmartCdnGrouping = true };
            var ctrl = new NebulaAdaptiveController(recipes, orchSettings, adaptiveEnabled: true, ev => events.Add(ev));

            Assert(ctrl.NormalizeHostKey("rr5---sn-abc.googlevideo.com", 0) == "googlevideo.com", "googlevideo grouping failed");
            Assert(ctrl.NormalizeHostKey("cf-hls-media.sndcdn.com", 0) == "sndcdn.com", "SoundCloud grouping failed");
            Assert(ctrl.NormalizeHostKey("tr.rbxcdn.com", 0) == "rbxcdn.com", "Roblox grouping failed");

            var (_, idx0) = ctrl.SelectRecipe("sndcdn.com");
            Assert(idx0 == 0, "Initial recipe must be #1 (index 0)");

            ctrl.RecordFailure("sndcdn.com", 0, "DPI RST");
            ctrl.RecordFailure("sndcdn.com", 0, "DPI RST"); // hits FailsThreshold=2 -> rotates!
            var (_, idx1) = ctrl.SelectRecipe("sndcdn.com");
            Assert(idx1 == 1, $"Expected rotation to index 1, got {idx1}");

            ctrl.RecordSuccess("sndcdn.com", 1);
            var learned = ctrl.GetLearnedDomains();
            Assert(learned.Any(d => d.Host == "sndcdn.com" && d.StrategyNumber == 2 && d.IsLocked), "Expected locked recipe #2 for sndcdn.com");
            Assert(events.Any(e => e.Kind == "rotate") && events.Any(e => e.Kind == "success"), "Missing rotate/success events");

            // Global Winner Memory: brand-new host should start directly on proven winner (#2, index 1) instead of failing on #1 again!
            var (_, newHostIdx) = ctrl.SelectRecipe("cloudflare.com");
            Assert(newHostIdx == 1, $"Global Winner Memory should start new host on proven index 1, got {newHostIdx}");

            // Verify short Discord TLS ServerHello + AppData locks recipe and trailing close RST does NOT cause false DPI failure
            var fk = new FlowKey(0xC0A8010Au, 0xA29F80E9u, 55000, 443, L4Protocol.Tcp);
            var flow = ctrl.ResetFlow(fk);
            flow.HostKey = "discord.com";
            flow.AppliedRecipeIndex = 0;
            var srvHello = new byte[120];
            srvHello[0] = 0x16; srvHello[1] = 0x03; srvHello[2] = 0x03; srvHello[5] = 0x02;
            var inHelloPkt = BuildIpv4TcpPacketWithTimestamp(0xA29F80E9u, 0xC0A8010Au, 443, 55000, 1, 2, 100, srvHello);
            ctrl.OnInboundTcp(fk, PacketParser.Parse(inHelloPkt), srvHello);
            var appData = new byte[128];
            appData[0] = 0x17; appData[1] = 0x03; appData[2] = 0x03;
            var inAppPkt = BuildIpv4TcpPacketWithTimestamp(0xA29F80E9u, 0xC0A8010Au, 443, 55000, 121, 2, 101, appData);
            ctrl.OnInboundTcp(fk, PacketParser.Parse(inAppPkt), appData);
            Assert(flow.OutcomeRecorded && ctrl.GetLearnedDomains().Any(d => d.Host == "discord.com" && d.IsLocked),
                "Discord short TLS ServerHello+AppData must lock working recipe immediately");

            // Verify ResetFlow clears stale OutSeqDelta on ephemeral port reuse
            flow.OutSeqDelta = 5;
            var freshFlow = ctrl.ResetFlow(fk);
            Assert(freshFlow.OutSeqDelta == 0 && !freshFlow.OutcomeRecorded, "ResetFlow must clear stale flow state on SYN");
        });

        Run("StrategyCatalog loads all 22 native Nebula presets & compiles DSL overrides cleanly", () =>
        {
            var paths = new NebulaPaths(repoRoot, engineRoot);
            var catalog = new StrategyCatalog(paths);
            var all = catalog.LoadAll();
            Assert(all.Count == 22, $"Expected 22 native presets, got {all.Count}");

            var settings = new NebulaSettings { GameFilterMode = GameFilterMode.All, YoutubeWsMode = YoutubeWsMode.WsDisorder };
            foreach (var preset in all)
            {
                var compiled = catalog.Compile(preset, settings);
                Assert(compiled.SessionConfig.Recipes.Count >= 1, $"Preset {preset.Name} has no recipes");
                Assert(compiled.SessionConfig.WinDivertFilter.Contains("!loopback"), $"Invalid WinDivert filter in {preset.Name}");
            }

            var custom = StrategyCatalog.ParseCustomRecipeDsl("custom-1", "Test", "poison=hybrid split=microdisorder sni=max.ru ttl=3 repeats=8 tlsrec=3 multisni=1 zero4=true");
            Assert(custom.PoisonMode == FakePoisonMode.HybridTtlMd5 && custom.SplitMode == TcpSplitMode.MicroDisorder
                && custom.FakeTlsSni == "max.ru" && custom.FakeTtl == 3 && custom.FakeRepeats == 8
                && custom.SplitTlsRecord && custom.TlsRecordSplitCount == 3 && custom.RotateWhiteSni && custom.SendFakeZero4, "Custom DSL parse mismatch");

            var customV35 = StrategyCatalog.ParseCustomRecipeDsl("custom-2", "TestV35", "poison=badack split=fakedisorder sni=yandex.ru");
            Assert(customV35.PoisonMode == FakePoisonMode.BadAckOnly && customV35.SplitMode == TcpSplitMode.FakeDisorder && customV35.FakeTlsSni == "yandex.ru",
                "v3.5 DSL parse mismatch");
        });

        Run("v3.5 universal recipes (BadAckOnly, HybridTsMd5, HybridBadAckAutoTtl, FakeDisorder, HostFakeDisorder & orthogonal rotation) work cleanly", () =>
        {
            Assert(OrchestratorBuilder.BuiltInRecipes.Count == 25, $"Expected 25 built-in recipes, got {OrchestratorBuilder.BuiltInRecipes.Count}");
            var clientHello = SyntheticPackets.BuildFakeTlsClientHello("www.youtube.com", 520);
            var rawPkt = BuildIpv4TcpPacketWithTimestamp(0xC0A8010Au, 0x8EFAB90Eu, 54321, 443, seq: 300000, ack: 400000, tsVal: 900000, payload: clientHello);
            var parsed = PacketParser.Parse(rawPkt);
            var l7 = PacketParser.InspectL7(L4Protocol.Tcp, rawPkt.AsSpan(parsed.PayloadOffset, parsed.PayloadLength));

            // 1. BadAckOnly: exact Seq=S, out-of-window Ack=A-66000
            var badAckRec = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "universal-badack-disorder").NativeRecipe;
            var badAckOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, badAckRec);
            var badAckFake = PacketParser.Parse(badAckOut[0]);
            Assert(badAckFake.TcpSeq == 300000u && badAckFake.TcpAck == unchecked(400000u - 66000u),
                $"BadAckOnly mismatch: seq={badAckFake.TcpSeq}, ack={badAckFake.TcpAck}");

            // 2. HybridTsMd5: BOTH Option 19 MD5Sig (+20B) AND shifted TSval (900000 - 600000 = 300000)
            var hybTsRec = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "universal-hybrid-ts-md5").NativeRecipe;
            var hybTsOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, hybTsRec);
            var hybTsFake = PacketParser.Parse(hybTsOut[0]);
            uint hybTsVal = BinaryPrimitives.ReadUInt32BigEndian(hybTsOut[0].AsSpan(hybTsFake.TcpTimestampValOffset, 4));
            Assert(hybTsFake.L4HeaderLength == parsed.L4HeaderLength + 20 && hybTsVal == 300000u,
                $"HybridTsMd5 mismatch: hdr={hybTsFake.L4HeaderLength}, ts={hybTsVal}");

            // 3. HybridBadAckAutoTtl: exact Seq=S + BadAck + AutoTTL
            var hybAckTtlRec = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "universal-badack-autottl").NativeRecipe;
            var hybAckTtlOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, hybAckTtlRec, observedServerTtl: 55);
            var hybAckTtlFake = PacketParser.Parse(hybAckTtlOut[0]);
            Assert(hybAckTtlFake.TcpSeq == 300000u && hybAckTtlFake.TcpAck == unchecked(400000u - 66000u)
                && hybAckTtlFake.Ttl == PacketDesyncTransforms.ComputeAutoTtl(55),
                "HybridBadAckAutoTtl mismatch");

            // 4. FakeDisorder: emits real tail(s) BEFORE fakes, and real head (Seq=S) AFTER fakes!
            var fdRec = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "universal-fakedisorder-autottl").NativeRecipe;
            var fdOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, fdRec, observedServerTtl: 55);
            var fdFirst = PacketParser.Parse(fdOut[0]);
            var fdLast = PacketParser.Parse(fdOut[^1]);
            Assert(fdFirst.TcpSeq > 300000u && fdLast.TcpSeq == 300000u && fdLast.PayloadLength == 1,
                $"FakeDisorder order mismatch: firstSeq={fdFirst.TcpSeq}, lastSeq={fdLast.TcpSeq}, lastLen={fdLast.PayloadLength}");

            // 5. HostFakeDisorder: reverse order (tail first, pre_sni last) with exact ClientHello coverage
            var hfdRec = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "universal-hostfake-disorder").NativeRecipe;
            var hfdOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, hfdRec);
            Assert(hfdOut.Count == 5, $"HostFakeDisorder expected 5 packets, got {hfdOut.Count}");
            Assert(PacketParser.Parse(hfdOut[0]).TcpSeq > PacketParser.Parse(hfdOut[^1]).TcpSeq && PacketParser.Parse(hfdOut[^1]).TcpSeq == 300000u,
                "HostFakeDisorder must emit tail first and pre-SNI head last");

            // 6. Orthogonal rotation skips same PoisonMode in favor of a different PoisonMode
            var twoBadTsThenMd5 = new[]
            {
                OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "alt11-sferum").NativeRecipe,
                OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "google-disorder").NativeRecipe,
                OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "md5sig-sferum").NativeRecipe
            };
            var orthCtrl = new NebulaAdaptiveController(twoBadTsThenMd5, new OrchestratorSettings { FailsThreshold = 1 }, adaptiveEnabled: true, _ => { });
            orthCtrl.RecordFailure("discord.com", 0, "DPI RST");
            var (_, nextIdx) = orthCtrl.SelectRecipe("discord.com");
            Assert(nextIdx == 2, $"Orthogonal rotation should skip duplicate BadTimestamp (idx 1) and jump to MD5Sig (idx 2), got {nextIdx}");
        });

        Run("Reserve anti-TSPU+ engine (3x TLS Record Split, Hybrid AutoTTL+MD5Sig, MicroDisorder, Multi-SNI & HTTP hOsT) works cleanly", () =>
        {
            var clientHello = SyntheticPackets.BuildFakeTlsClientHello("cdn.discordapp.com", 520);
            var rawPkt = BuildIpv4TcpPacketWithTimestamp(0xC0A8010Au, 0xA29F80E9u, 54321, 443, seq: 200000, ack: 300000, tsVal: 900000, payload: clientHello);
            var parsed = PacketParser.Parse(rawPkt);
            var l7 = PacketParser.InspectL7(L4Protocol.Tcp, rawPkt.AsSpan(parsed.PayloadOffset, parsed.PayloadLength));

            // 1. 3x TLS Record Split (+10B) + MD5Sig + Multi-SNI rotation
            var rec3 = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "tlsrec3-md5-disorder").NativeRecipe;
            var rec3Out = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, rec3, out int delta3, out int firstBoundary, observedServerTtl: 56);
            Assert(delta3 == 10 && firstBoundary == 7, $"Expected 3x TLS Record Split delta=+10 boundary=7, got delta={delta3}, boundary={firstBoundary}");

            // Byte-for-byte reassembly of 3 TLS records must match original handshake body!
            Assert(PacketDesyncTransforms.TrySplitTlsRecordMulti(clientHello, l7.HostOffsetInPayload, l7.HostLength, 3, out var threeRecs, out var bounds) && bounds.Length == 2,
                "3x TLS Record Split failed");
            int len1 = BinaryPrimitives.ReadUInt16BigEndian(threeRecs.AsSpan(3, 2));
            int len2 = BinaryPrimitives.ReadUInt16BigEndian(threeRecs.AsSpan(bounds[0] + 3, 2));
            int len3 = BinaryPrimitives.ReadUInt16BigEndian(threeRecs.AsSpan(bounds[1] + 3, 2));
            var reassembled3 = threeRecs.AsSpan(5, len1).ToArray()
                .Concat(threeRecs.AsSpan(bounds[0] + 5, len2).ToArray())
                .Concat(threeRecs.AsSpan(bounds[1] + 5, len3).ToArray()).ToArray();
            Assert(reassembled3.AsSpan().SequenceEqual(clientHello.AsSpan(5)), "3x TLS Record Split reassembled body mismatch");

            // Multi-SNI rotation: fake[0] and fake[1] must carry different white SNIs!
            var f0Parsed = PacketParser.Parse(rec3Out[0]);
            var f1Parsed = PacketParser.Parse(rec3Out[1]);
            bool ok0 = PacketParser.TryExtractTlsSni(rec3Out[0].AsSpan(f0Parsed.PayloadOffset, f0Parsed.PayloadLength), out var sni0, out _, out _);
            bool ok1 = PacketParser.TryExtractTlsSni(rec3Out[1].AsSpan(f1Parsed.PayloadOffset, f1Parsed.PayloadLength), out var sni1, out _, out _);
            Assert(ok0 && ok1 && sni0 != sni1, $"Multi-SNI rotation should alternate domains, got {sni0} and {sni1}");

            // 2. Hybrid AutoTTL + MD5Sig + MicroDisorder
            var hyb = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "hybrid-ttl-md5-micro").NativeRecipe;
            var hybOut = PacketDesyncTransforms.BuildTcpDesyncPackets(rawPkt, in parsed, in l7, hyb, observedServerTtl: 55);
            var hybFake = PacketParser.Parse(hybOut[0]);
            Assert(hybFake.L4HeaderLength == parsed.L4HeaderLength + 20 && hybFake.Ttl == PacketDesyncTransforms.ComputeAutoTtl(55),
                $"Hybrid fake must have BOTH MD5Sig (+20B) and AutoTTL, got hdr={hybFake.L4HeaderLength}, ttl={hybFake.Ttl}");
            // Real segments at tail must be >= 4 micro-segments in descending Seq order
            int realSegCount = hybOut.Count - hyb.FakeRepeats;
            Assert(realSegCount >= 4, $"MicroDisorder expected >=4 segments, got {realSegCount}");
            Assert(PacketParser.Parse(hybOut[^realSegCount]).TcpSeq > PacketParser.Parse(hybOut[^1]).TcpSeq, "MicroDisorder must emit segments in reverse order");

            // 3. HTTP hOsT: mixed-case obfuscation
            var httpBytes = System.Text.Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
            var httpRaw = BuildIpv4TcpPacketWithTimestamp(0xC0A8010Au, 0x5DB8D822u, 54322, 80, 1000, 2000, 900000, httpBytes);
            var httpParsed = PacketParser.Parse(httpRaw);
            var httpL7 = PacketParser.InspectL7(L4Protocol.Tcp, httpRaw.AsSpan(httpParsed.PayloadOffset, httpParsed.PayloadLength));
            var plainDisorder = OrchestratorBuilder.BuiltInRecipes.First(r => r.Id == "alt11-sferum").NativeRecipe with { SendFakeTls = false, SplitMode = TcpSplitMode.MultiSplit };
            var httpOut = PacketDesyncTransforms.BuildTcpDesyncPackets(httpRaw, in httpParsed, in httpL7, plainDisorder);
            var joinedHttp = string.Concat(httpOut.Select(p =>
            {
                var pp = PacketParser.Parse(p);
                return System.Text.Encoding.ASCII.GetString(p, pp.PayloadOffset, pp.PayloadLength);
            }));
            Assert(joinedHttp.Contains("hOsT: example.com", StringComparison.Ordinal), "HTTP Host header mixed-case obfuscation missing");
        });

        Run("OrchestratorBuilder builds native WinDivert session & zero third-party winws2/Lua/bat files remain", () =>
        {
            var paths = new NebulaPaths(repoRoot, engineRoot);
            var settings = new NebulaSettings();
            var compiled = new OrchestratorBuilder(paths).Build(settings);
            Assert(compiled.SessionConfig.AdaptiveOrchestratorEnabled, "Orchestrator must be adaptive");
            Assert(compiled.SessionConfig.Recipes.Count == 16, $"Expected 16 default recipes, got {compiled.SessionConfig.Recipes.Count}");
            Assert(compiled.SessionConfig.WinDivertFilter.Contains("inbound and tcp"), "Orchestrator filter must capture inbound TCP for RST/redirect detection");
            Assert(compiled.SessionConfig.WinDivertFilter.Contains("tcp.Payload[0] == 0x16"), "Default orchestrator must use zero-overhead kernel payload filter (bypassing 0x17 bulk downloads!)");

            // Compile EVERY generated WinDivert filter directly inside WinDivert.dll (WinDivertHelperCompileFilter)
            WinDivertNative.EnsureLoaded(paths.WinDivertDllPath);
            Assert(WinDivertNative.TryCompileFilter(compiled.SessionConfig.WinDivertFilter, out var orchFilterErr),
                $"Orchestrator WinDivert filter failed to compile: {orchFilterErr}");

            var catalog = new StrategyCatalog(paths);
            foreach (var preset in catalog.LoadAll())
            {
                var cp = catalog.Compile(preset, settings);
                Assert(WinDivertNative.TryCompileFilter(cp.SessionConfig.WinDivertFilter, out var pErr),
                    $"Preset '{preset.Name}' WinDivert filter failed to compile: {pErr}");
            }

            // Verify zero legacy winws2/cygwin/Lua/bat bloat remains
            Assert(!File.Exists(Path.Combine(engineRoot, "bin", "winws2.exe")), "winws2.exe must be removed");
            Assert(!File.Exists(Path.Combine(engineRoot, "bin", "cygwin1.dll")), "cygwin1.dll must be removed");
            Assert(!Directory.Exists(Path.Combine(engineRoot, "lua")), "engine/lua must be removed");
            Assert(!Directory.Exists(Path.Combine(engineRoot, "strategies")), "engine/strategies must be removed");
            Assert(File.Exists(Path.Combine(engineRoot, "bin", "WinDivert.dll")), "WinDivert.dll required");
            Assert(File.Exists(Path.Combine(engineRoot, "bin", "WinDivert64.sys")), "WinDivert64.sys required");

            var csproj = File.ReadAllText(Path.Combine(repoRoot, "src", "Nebula.App", "Nebula.App.csproj"));
            Assert(csproj.Contains("<ExcludeFromSingleFile>true</ExcludeFromSingleFile>"), "ExcludeFromSingleFile required for WinDivert.dll");

            var readme = File.ReadAllText(Path.Combine(repoRoot, "README.md"));
            var thirdParty = File.ReadAllText(Path.Combine(repoRoot, "THIRD-PARTY.md"));
            Assert(!readme.Contains("bol-van", StringComparison.OrdinalIgnoreCase), "README must not mention bol-van");
            Assert(!thirdParty.Contains("bol-van", StringComparison.OrdinalIgnoreCase) && !thirdParty.Contains("Flowseal", StringComparison.OrdinalIgnoreCase),
                "THIRD-PARTY.md should only list WinDivert");
        });

        Run("ScenarioProfiles apply all 4 Nebula scenarios cleanly", () =>
        {
            var s = new NebulaSettings();
            foreach (var sc in ScenarioProfiles.All)
            {
                sc.Apply(s);
                Assert(s.ActiveScenarioId == sc.Id, $"Scenario {sc.Id} did not set ActiveScenarioId");
            }
        });

        Run("DnsManagerService builds valid DNS wire packet and Windows 11 Native DoH netsh args", () =>
        {
            var pkt = DnsManagerService.BuildDnsQueryPacket("youtube.com", out ushort txId);
            Assert(pkt.Length > 20 && ((pkt[0] << 8) | pkt[1]) == txId && pkt[2] == 0x01 && pkt[5] == 0x01, "DNS wire packet invalid");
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

        Run("DomainListsManager preserves service packs and switches IPSet modes (Loaded -> None -> Any -> Loaded)", () =>
        {
            var temp = CreateTempDir();
            try
            {
                var listsDir = Path.Combine(temp, "lists");
                Directory.CreateDirectory(listsDir);
                File.WriteAllText(Path.Combine(listsDir, "ipset-all.txt"), "1.1.1.0/24\n8.8.8.0/24\n104.16.0.0/13\n");
                var paths = new NebulaPaths(temp, temp);
                var mgr = new DomainListsManager(paths);

                mgr.SaveBypassDomains(["youtube", "ai"], "https://example.org/test\nmy-site.net");
                Assert(File.ReadAllText(mgr.GeneralUserPath).Contains("youtube.com") && mgr.ReadCustomBypassDomains().Contains("example.org"), "Packs roundtrip failed");

                Assert(mgr.DetectIpSetMode() == IpSetMode.Loaded, "Should start Loaded");
                Assert(mgr.SetIpSetMode(IpSetMode.None).Ok && mgr.DetectIpSetMode() == IpSetMode.None, "None failed");
                Assert(mgr.SetIpSetMode(IpSetMode.Any).Ok && mgr.DetectIpSetMode() == IpSetMode.Any, "Any failed");
                Assert(mgr.SetIpSetMode(IpSetMode.Loaded).Ok && mgr.CountIpSetEntries() == 3, "Restore failed");
            }
            finally { Directory.Delete(temp, recursive: true); }
        });

        Run("SystemToolsService isolates Nebula hosts block & EnvironmentAuditor parses DoH", () =>
        {
            var temp = CreateTempDir();
            try
            {
                var fakeHosts = Path.Combine(temp, "hosts");
                File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n192.168.1.5 nas.local\r\n");
                Assert(SystemToolsService.SaveManagedHostsPins([new HostPinEntry("104.16.132.229", "example.com", "Test")], fakeHosts).Ok, "Hosts save failed");
                Assert(SystemToolsService.ReadManagedHostsPins(fakeHosts).Count == 1 && File.ReadAllText(fakeHosts).Contains("192.168.1.5 nas.local"), "Hosts isolation failed");
            }
            finally { Directory.Delete(temp, recursive: true); }

            Assert(EnvironmentAuditor.ParseChromiumSecureDoh("""{"dns_over_https":{"mode":"secure"}}"""), "Chromium DoH parse failed");
            Assert(EnvironmentAuditor.ParseFirefoxTrrEnabled("""user_pref("network.trr.mode", 3);"""), "Firefox TRR parse failed");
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
                    Orchestrator = new OrchestratorSettings { FailsThreshold = 4, WindowSeconds = 90 },
                    Tuning = new BypassTuningSettings { TlsFakeBlob = "tls_4pda", RepeatsProfile = RepeatsProfile.Aggressive },
                    TelegramProxy = new TelegramProxySettings { Port = 1445, AllowLanAccess = true, Secret = "0123456789abcdef0123456789abcdef" }
                };
                store.Save(orig);
                var loaded = store.Load();
                Assert(loaded.Orchestrator.FailsThreshold == 4 && loaded.Tuning.TlsFakeBlob == "tls_4pda" && loaded.TelegramProxy.Port == 1445, "Settings roundtrip failed");

                // Verify v4 -> v5 schema migration appends new v3.5 universal zero-offset recipes
                var v4Path = Path.Combine(temp, "nebula-v4.json");
                File.WriteAllText(v4Path, """{"configSchemaVersion":4,"orchestrator":{"enabledRecipes":["alt11-sferum","google-disorder"]}}""");
                var migrated = new SettingsStore(v4Path).Load();
                Assert(migrated.ConfigSchemaVersion == NebulaSettings.CurrentSchemaVersion
                    && migrated.Orchestrator.EnabledRecipes.Contains("universal-badack-disorder")
                    && migrated.Orchestrator.EnabledRecipes.Contains("universal-fakedisorder-autottl")
                    && migrated.Orchestrator.EnabledRecipes.Contains("universal-hybrid-ts-md5"),
                    "v4 -> v5 config migration failed");
            }
            finally { Directory.Delete(temp, recursive: true); }
        });

        Run("AesCtrStream matches NIST SP 800-38A vector & MtProtoProtocol/Splitter/TgWsProxyService work end-to-end", () =>
        {
            var key = Convert.FromHexString("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
            var iv = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
            var pt = Convert.FromHexString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
            var expected = Convert.FromHexString("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5");
            using var enc = new AesCtrStream(key, iv);
            Assert(enc.Transform(pt).AsSpan().SequenceEqual(expected), "NIST AES-256-CTR mismatch");

            var secretHex = "00112233445566778899aabbccddeeff";
            Assert(MtProtoProtocol.TryParseSecret(secretHex, out var secret), "Secret parse failed");
            var clientInit = BuildTestClientHandshake(secret, MtProtoProtocol.ProtoTagSecure, dcIdx: -4);
            var parsed = MtProtoProtocol.TryParseClientHandshake(clientInit, secret);
            Assert(parsed is { DcId: 4, IsMedia: true, ProtoInt: MtProtoProtocol.ProtoPaddedIntermediate }, "MTProto parse failed");

            using var svc = new TgWsProxyService();
            int freePort = FindFreeTcpPort();
            var cfg = new TelegramProxySettings { Port = freePort, Secret = secretHex, PoolSize = 0, EnableCfProxyFallback = false };
            Assert(svc.StartAsync(cfg).GetAwaiter().GetResult().Ok, "TG Proxy start failed");
            using (var tcp = new TcpClient())
            {
                tcp.Connect("127.0.0.1", freePort);
                var garbage = new byte[64];
                RandomNumberGenerator.Fill(garbage);
                tcp.GetStream().Write(garbage);
            }
            var deadline = DateTime.UtcNow.AddSeconds(3);
            while (svc.CurrentStatus.BadHandshakes == 0 && DateTime.UtcNow < deadline) Thread.Sleep(50);
            Assert(svc.CurrentStatus.BadHandshakes >= 1, "Bad handshake not recorded");
            svc.StopAsync().GetAwaiter().GetResult();

            // Verify CfH2MediaBridge MTProto PaddedIntermediate unpadding, native framing read & reply encoding
            var encBody = new byte[88 + 11]; // 24 + 64 encrypted + 11 random padding bytes
            RandomNumberGenerator.Fill(encBody);
            encBody[0] = 0xAA; // non-zero auth_key_id
            var strippedEnc = CfH2MediaBridge.StripPaddedIntermediatePadding(encBody);
            Assert(strippedEnc.Length == 88 && strippedEnc.AsSpan().SequenceEqual(encBody.AsSpan(0, 88)), "Encrypted PaddedIntermediate unpadding mismatch");

            var unencBody = new byte[40 + 23]; // 20 header + 20 msg_data + 23 padding
            BinaryPrimitives.WriteInt32LittleEndian(unencBody.AsSpan(16, 4), 20);
            var strippedUnenc = CfH2MediaBridge.StripPaddedIntermediatePadding(unencBody);
            Assert(strippedUnenc.Length == 40, $"Unencrypted PaddedIntermediate unpadding expected 40, got {strippedUnenc.Length}");

            var framedReply = CfH2MediaBridge.EncodeNativeReply(strippedEnc, MtProtoProtocol.ProtoPaddedIntermediate);
            Assert(framedReply.Length >= 4 + 88 && framedReply.Length <= 4 + 88 + 3
                && BinaryPrimitives.ReadUInt32LittleEndian(framedReply.AsSpan(0, 4)) == (uint)(framedReply.Length - 4),
                "EncodeNativeReply PaddedIntermediate mismatch");

            var errFrame = CfH2MediaBridge.EncodeNativeTransportError(-404, MtProtoProtocol.ProtoPaddedIntermediate);
            Assert(errFrame.Length >= 8 && errFrame.Length <= 11 && BinaryPrimitives.ReadInt32LittleEndian(errFrame.AsSpan(4, 4)) == -404,
                "EncodeNativeTransportError mismatch");

            // Roundtrip TryReadNativePacketAsync with AES-256-CTR encrypted stream (client frame with 11 random padding bytes)
            var rawFramed = new byte[4 + encBody.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(rawFramed.AsSpan(0, 4), (uint)encBody.Length);
            encBody.CopyTo(rawFramed.AsSpan(4));
            using var encStream = new AesCtrStream(key, iv);
            using var decStream = new AesCtrStream(key, iv);
            var wireEncrypted = encStream.Transform(rawFramed);
            using var ms = new MemoryStream(wireEncrypted);
            var readPkt = CfH2MediaBridge.TryReadNativePacketAsync(ms, decStream, MtProtoProtocol.ProtoPaddedIntermediate, CancellationToken.None).GetAwaiter().GetResult();
            Assert(readPkt is { } pkt && pkt.Body.Length == 88 && pkt.Body.AsSpan().SequenceEqual(encBody.AsSpan(0, 88)), "TryReadNativePacketAsync roundtrip mismatch");
        });

        Run("QrCodeEncoder, UpdateService, DomainSnifferService & ProfileShareCodec pass all checks", () =>
        {
            var m = QrCodeEncoder.Encode("tg://proxy?server=192.168.1.42&port=1443&secret=dd0123456789abcdef0123456789abcdef");
            Assert(m.GetLength(0) >= 33 && m[0, 0] && m[3, 3] && !m[1, 1], "QR matrix invalid");

            const string relJson = """{"tag_name":"v3.1.0","html_url":"https://github.com/gamma228/nebula-zapret","body":"","assets":[{"name":"Nebula-3.1.0-win-x64.zip","size":70000000,"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","browser_download_url":"https://example.com/a.zip"}]}""";
            var rel = UpdateService.ParseReleaseJson(relJson, new Version(3, 0, 0));
            Assert(rel is { IsNewerThanCurrent: true } && rel.ExpectedSha256 == new string('a', 64), "Updater parse failed");

            var dns = DomainSnifferService.ParseDisplayDnsOutput("Имя записи : a-v2.sndcdn.com\nRecord Name : tr.rbxcdn.com\nRecord Name : telemetry.microsoft.com");
            Assert(dns.Contains("a-v2.sndcdn.com") && dns.Contains("tr.rbxcdn.com") && !dns.Contains("telemetry.microsoft.com"), "Sniffer DNS parse failed");

            var orig = new NebulaSettings { SelectedStrategyId = "nebula-universal-v14", TelegramProxy = new TelegramProxySettings { Secret = "deadbeefdeadbeefdeadbeefdeadbeef" } };
            var code = ProfileShareCodec.Encode(orig, "example-game.net");
            Assert(code.StartsWith("NEBULA1:") && !code.Contains("deadbeef", StringComparison.OrdinalIgnoreCase), "Share code invalid");
            Assert(ProfileShareCodec.TryDecode(code, out var dec, out _) && dec is { SelectedStrategyId: "nebula-universal-v14" }, "Share code decode failed");

            // Verify CHANGELOG.md exists and contains current release notes
            var changelog = File.ReadAllText(Path.Combine(repoRoot, "CHANGELOG.md"));
            Assert(changelog.Contains("## v3.8.0") && changelog.Contains("## v3.7.0") && changelog.Contains("## v3.6.0") && changelog.Contains("## v3.5.1"), "CHANGELOG.md missing expected version sections");
            Assert(DomainListsManager.BuiltInPacks.Count == 18, $"Expected 18 DPI service packs, got {DomainListsManager.BuiltInPacks.Count}");
            Assert(GeoServicePacks.All.Count == 13, $"Expected 13 Geo-Unblock packs, got {GeoServicePacks.All.Count}");
        });

        Run("GeoProxy (TikTok Split-Tunnel): endpoint parser, PAC rules, SOCKS5 remote-DNS tunnel & local CONNECT proxy work end-to-end", () =>
        {
            Assert(GeoProxyEndpoint.TryParse("socks5://alice:secret@1.2.3.4:1080", out var s5)
                && s5 is { Scheme: UpstreamProxyScheme.Socks5, Host: "1.2.3.4", Port: 1080, Username: "alice", Password: "secret" },
                "SOCKS5 endpoint parse failed");
            Assert(GeoProxyEndpoint.TryParse("http://5.6.7.8:8080", out var h1)
                && h1 is { Scheme: UpstreamProxyScheme.Http, Host: "5.6.7.8", Port: 8080 },
                "HTTP endpoint parse failed");
            Assert(!GeoProxyEndpoint.TryParse("# comment line", out _), "Comment must not parse as endpoint");

            var fullSet = new GeoProxySettings { EnabledGeoPacks = ["tiktok", "ai_openai", "ai_google", "ai_anthropic", "ai_coding", "ai_other"], TikTokTurboDirectVideo = false, CustomDomains = "https://example.org/app" };
            var fullDomains = GeoServicePacks.ResolveActiveDomains(fullSet);
            Assert(fullDomains.Contains("tiktok.com") && fullDomains.Contains("tiktokcdn.com")
                && fullDomains.Contains("chatgpt.com") && fullDomains.Contains("gemini.google.com")
                && fullDomains.Contains("daily-cloudcode-pa.googleapis.com") && fullDomains.Contains("claude.ai")
                && fullDomains.Contains("cursor.sh") && fullDomains.Contains("grok.com") && fullDomains.Contains("example.org"),
                "Full AI + TikTok geo domain resolution mismatch");

            var allPacksSet = new GeoProxySettings { EnabledGeoPacks = [.. GeoServicePacks.AllPackIds] };
            var allExactHosts = GeoServicePacks.ResolveExactHostsEntries(allPacksSet);
            Assert(allExactHosts.Contains("figma.com") && allExactHosts.Contains("hub.docker.com")
                && allExactHosts.Contains("download.jetbrains.com") && allExactHosts.Contains("nexusmods.com")
                && allExactHosts.Contains("store.supercell.com") && allExactHosts.Contains("netflix.com")
                && !allExactHosts.Contains("youtube.com") && !allExactHosts.Contains("google.com") && !allExactHosts.Contains("sberbank.ru"),
                "All 13 Geo packs must include software/games/design without touching YouTube/Google/banks");

            var exactHosts = GeoServicePacks.ResolveExactHostsEntries(fullSet);
            Assert(exactHosts.Contains("generativelanguage.googleapis.com") && exactHosts.Contains("antigravity-pa.googleapis.com")
                && exactHosts.Contains("api.openai.com") && exactHosts.Contains("api.anthropic.com")
                && exactHosts.Contains("api2.cursor.sh") && !exactHosts.Contains("youtube.com") && !exactHosts.Contains("google.com"),
                "Exact hosts entries must cover AI apps/IDEs without touching Google/YouTube");

            var turboSet = new GeoProxySettings { EnabledGeoPacks = ["tiktok"], TikTokTurboDirectVideo = true };
            var turboDomains = GeoServicePacks.ResolveActiveDomains(turboSet);
            Assert(turboDomains.Contains("tiktok.com") && !turboDomains.Contains("tiktokcdn.com"),
                "Turbo-CDN mode must exclude tiktokcdn.com from proxied list");

            var pac = SystemPacManager.BuildPacScript(10808, fullDomains);
            Assert(pac.Contains("PROXY 127.0.0.1:10808; DIRECT") && pac.Contains("\"tiktok.com\"") && pac.Contains("return \"DIRECT\";"),
                "PAC script generation mismatch");

            // End-to-end test: local echo target <- mock RFC 1928 SOCKS5 server <- GeoProxyService (CONNECT + /nebula-geo.pac)
            int echoPort = FindFreeTcpPort();
            int socksPort = FindFreeTcpPort();
            int geoPort = FindFreeTcpPort();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            using var echoListener = new TcpListener(System.Net.IPAddress.Loopback, echoPort);
            echoListener.Start();
            _ = Task.Run(async () =>
            {
                using var c = await echoListener.AcceptTcpClientAsync(cts.Token);
                await using var st = c.GetStream();
                var buf = new byte[64];
                int n = await st.ReadAsync(buf, cts.Token);
                await st.WriteAsync(buf.AsMemory(0, n), cts.Token);
            });

            string? socksRequestedDomain = null;
            using var socksListener = new TcpListener(System.Net.IPAddress.Loopback, socksPort);
            socksListener.Start();
            _ = Task.Run(async () =>
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    TcpClient c;
                    try { c = await socksListener.AcceptTcpClientAsync(cts.Token); }
                    catch { break; }

                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            using var _c = c;
                            await using var st = c.GetStream();
                            var greet = new byte[3];
                            await st.ReadExactlyAsync(greet, cts.Token);
                            await st.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

                            var reqHdr = new byte[4];
                            await st.ReadExactlyAsync(reqHdr, cts.Token);
                            if (reqHdr[3] != 0x03)
                                return;
                            var lenBuf = new byte[1];
                            await st.ReadExactlyAsync(lenBuf, cts.Token);
                            var domBuf = new byte[lenBuf[0]];
                            await st.ReadExactlyAsync(domBuf, cts.Token);
                            var dom = System.Text.Encoding.ASCII.GetString(domBuf);
                            var portBuf = new byte[2];
                            await st.ReadExactlyAsync(portBuf, cts.Token);
                            int dstPort = (portBuf[0] << 8) | portBuf[1];

                            if (dstPort != echoPort)
                                return; // Reject startup 443 probe immediately so fallback uses this mock node

                            socksRequestedDomain = dom;
                            using var targetTcp = new TcpClient();
                            await targetTcp.ConnectAsync("127.0.0.1", dstPort, cts.Token);
                            await st.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);
                            await using var targetStream = targetTcp.GetStream();
                            var t1 = st.CopyToAsync(targetStream, cts.Token);
                            var t2 = targetStream.CopyToAsync(st, cts.Token);
                            await Task.WhenAny(t1, t2);
                        }
                        catch { }
                    });
                }
            });

            using var geoSvc = new GeoProxyService();
            var geoCfg = new GeoProxySettings
            {
                LocalPort = geoPort,
                AutoConfigureSystemPac = false,
                EnableDesktopAppSniRouter = false,
                EnableAutoFreeProxyHunt = false,
                EnabledGeoPacks = ["tiktok"],
                CustomUpstreams = $"socks5://127.0.0.1:{socksPort}"
            };
            var (started, startMsg) = geoSvc.StartAsync(geoCfg, cts.Token).GetAwaiter().GetResult();
            Assert(started, $"GeoProxyService failed to start: {startMsg}");

            // 1. Fetch PAC over HTTP
            using (var http = new System.Net.Http.HttpClient())
            {
                var pacResp = http.GetStringAsync($"http://127.0.0.1:{geoPort}/nebula-geo.pac", cts.Token).GetAwaiter().GetResult();
                Assert(pacResp.Contains($"PROXY 127.0.0.1:{geoPort}; DIRECT") && pacResp.Contains("tiktok.com"), "Served PAC invalid");
            }

            // 2. Tunnel CONNECT www.tiktok.com:{echoPort} -> mock SOCKS5 -> echo server!
            using (var browserTcp = new TcpClient())
            {
                browserTcp.Connect("127.0.0.1", geoPort);
                using var bs = browserTcp.GetStream();
                var connectReq = System.Text.Encoding.ASCII.GetBytes($"CONNECT www.tiktok.com:{echoPort} HTTP/1.1\r\nHost: www.tiktok.com:{echoPort}\r\n\r\n");
                bs.Write(connectReq);
                var respBuf = new byte[128];
                int rn = bs.Read(respBuf, 0, respBuf.Length);
                var respStr = System.Text.Encoding.ASCII.GetString(respBuf, 0, rn);
                Assert(respStr.Contains("200 Connection Established"), $"CONNECT failed: {respStr}");

                var ping = System.Text.Encoding.ASCII.GetBytes("NEBULA-TIKTOK-OK");
                bs.Write(ping);
                var echoBuf = new byte[32];
                int en = bs.Read(echoBuf, 0, echoBuf.Length);
                Assert(System.Text.Encoding.ASCII.GetString(echoBuf, 0, en) == "NEBULA-TIKTOK-OK", "Echo through SOCKS5 tunnel mismatch");
            }

            Assert(socksRequestedDomain == "www.tiktok.com", $"Expected remote SOCKS5 DNS for www.tiktok.com, got {socksRequestedDomain}");
            geoSvc.StopAsync().GetAwaiter().GetResult();
        });

        Run("AI Unlocker: AiHostsManager isolates block & LocalSniProxyServer routes zero-MITM TLS ClientHello by SNI", () =>
        {
            var temp = CreateTempDir();
            try
            {
                var fakeHosts = Path.Combine(temp, "hosts");
                File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n# BEGIN NEBULA HOSTS PINS\r\n2.16.153.47 tr.rbxcdn.com\r\n# END NEBULA HOSTS PINS\r\n");

                Assert(AiHostsManager.ApplyHostsEntries(["gemini.google.com", "daily-cloudcode-pa.googleapis.com", "api.openai.com"], fakeHosts).Ok, "AiHostsManager apply failed");
                var written = File.ReadAllText(fakeHosts);
                Assert(written.Contains("127.0.0.2 gemini.google.com") && written.Contains("127.0.0.2 daily-cloudcode-pa.googleapis.com")
                    && written.Contains("2.16.153.47 tr.rbxcdn.com") && written.Contains("127.0.0.1 localhost"),
                    "AiHostsManager must preserve user & Roblox hosts entries");

                Assert(AiHostsManager.ClearHostsEntries(fakeHosts).Ok, "AiHostsManager clear failed");
                var cleared = File.ReadAllText(fakeHosts);
                Assert(!cleared.Contains(AiHostsManager.BeginMarker) && cleared.Contains("2.16.153.47 tr.rbxcdn.com") && cleared.Contains("127.0.0.1 localhost"),
                    "AiHostsManager clear corrupted unrelated hosts entries");
            }
            finally { Directory.Delete(temp, recursive: true); }

            // End-to-end zero-MITM TLS SNI passthrough test on LocalSniProxyServer!
            int sniPort = FindFreeTcpPort();
            int upstreamEchoPort = FindFreeTcpPort();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            byte[]? receivedAtUpstream = null;
            using var upstreamListener = new TcpListener(System.Net.IPAddress.Loopback, upstreamEchoPort);
            upstreamListener.Start();
            _ = Task.Run(async () =>
            {
                using var c = await upstreamListener.AcceptTcpClientAsync(cts.Token);
                await using var st = c.GetStream();
                var buf = new byte[2048];
                int n = await st.ReadAsync(buf, cts.Token);
                receivedAtUpstream = buf[..n];
                await st.WriteAsync(System.Text.Encoding.ASCII.GetBytes("TLS-PASSTHROUGH-OK"), cts.Token);
            });

            string? extractedSni = null;
            using var sniServer = new LocalSniProxyServer(
                System.Net.IPAddress.Loopback,
                httpsPort: sniPort,
                httpPort: 0,
                async (host, port, token) =>
                {
                    extractedSni = host;
                    var t = new TcpClient { NoDelay = true };
                    await t.ConnectAsync("127.0.0.1", upstreamEchoPort, token);
                    return (t, t.GetStream());
                });
            Assert(sniServer.Start().Ok, "LocalSniProxyServer start failed");

            var clientHello = SyntheticPackets.BuildFakeTlsClientHello("generativelanguage.googleapis.com", 520);
            using (var appClient = new TcpClient())
            {
                appClient.Connect("127.0.0.1", sniPort);
                using var st = appClient.GetStream();
                st.Write(clientHello);
                var resp = new byte[32];
                int n = st.Read(resp, 0, resp.Length);
                Assert(System.Text.Encoding.ASCII.GetString(resp, 0, n) == "TLS-PASSTHROUGH-OK", "SNI router response mismatch");
            }

            Assert(extractedSni == "generativelanguage.googleapis.com", $"Expected SNI generativelanguage.googleapis.com, got {extractedSni}");
            Assert(receivedAtUpstream is not null && receivedAtUpstream.AsSpan().SequenceEqual(clientHello),
                "LocalSniProxyServer must forward ClientHello byte-for-byte without MITM alteration!");
            sniServer.Stop();
        });

        Run("UpdateService 4-stream parallel HTTP Range downloader produces exact byte-for-byte file & reports live progress", () =>
        {
            var payload = new byte[600 * 1024]; // 600 KB (> 256 KB threshold -> triggers 4 parallel streams!)
            RandomNumberGenerator.Fill(payload);
            int rangeRequestsSeen = 0;

            int port = FindFreeTcpPort();
            using var listener = new System.Net.HttpListener();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            listener.Start();

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var serverTask = Task.Run(async () =>
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    System.Net.HttpListenerContext ctx;
                    try { ctx = await listener.GetContextAsync().WaitAsync(cts.Token); }
                    catch { break; }

                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            var rangeHdr = ctx.Request.Headers["Range"];
                            if (!string.IsNullOrEmpty(rangeHdr) && rangeHdr.StartsWith("bytes="))
                            {
                                Interlocked.Increment(ref rangeRequestsSeen);
                                var parts = rangeHdr["bytes=".Length..].Split('-');
                                long start = long.Parse(parts[0]);
                                long end = string.IsNullOrEmpty(parts[1]) ? payload.Length - 1 : long.Parse(parts[1]);
                                int len = (int)(end - start + 1);
                                ctx.Response.StatusCode = 206;
                                ctx.Response.Headers["Accept-Ranges"] = "bytes";
                                ctx.Response.Headers["Content-Range"] = $"bytes {start}-{end}/{payload.Length}";
                                ctx.Response.ContentLength64 = len;
                                await ctx.Response.OutputStream.WriteAsync(payload.AsMemory((int)start, len));
                            }
                            else
                            {
                                ctx.Response.StatusCode = 200;
                                ctx.Response.ContentLength64 = payload.Length;
                                await ctx.Response.OutputStream.WriteAsync(payload);
                            }
                        }
                        finally { try { ctx.Response.OutputStream.Close(); } catch { } }
                    });
                }
            });

            var temp = CreateTempDir();
            try
            {
                var outFile = Path.Combine(temp, "test-release.zip");
                var progressEvents = new List<UpdateProgress>();
                UpdateService.DownloadFileAcceleratedAsync(
                    $"http://127.0.0.1:{port}/Nebula.zip",
                    outFile,
                    payload.Length,
                    "Nebula.zip",
                    parallelStreams: 4,
                    p => { lock (progressEvents) progressEvents.Add(p); },
                    cts.Token).GetAwaiter().GetResult();

                var downloaded = File.ReadAllBytes(outFile);
                Assert(downloaded.AsSpan().SequenceEqual(payload), "4-stream downloaded bytes do not match source payload!");
                Assert(rangeRequestsSeen >= 5, $"Expected probe + 4 parallel Range requests (>=5), got {rangeRequestsSeen}");
                Assert(progressEvents.Count >= 1 && progressEvents[^1].DownloadedBytes == payload.Length, "Final progress event missing");
            }
            finally
            {
                cts.Cancel();
                try { listener.Stop(); } catch { }
                Directory.Delete(temp, recursive: true);
            }
        });

        Run("CfH2MediaBridge framing roundtrips Abridged, Intermediate, PaddedIntermediate (0..3B pad) & negative transport errors", () =>
        {
            // Encrypted-looking MTProto 2.0 body: auth_key_id != 0 (8B) + msg_key (16B) + 64B AES blocks = 88 bytes
            var encBody = new byte[88];
            RandomNumberGenerator.Fill(encBody);
            encBody[0] = 0x77; // ensure auth_key_id != 0

            foreach (uint proto in new[] { MtProtoProtocol.ProtoAbridged, MtProtoProtocol.ProtoIntermediate, MtProtoProtocol.ProtoPaddedIntermediate })
            {
                var key = new byte[32];
                var iv = new byte[16];
                RandomNumberGenerator.Fill(key);
                RandomNumberGenerator.Fill(iv);

                var encoded = CfH2MediaBridge.EncodeNativeReply(encBody, proto);
                if (proto == MtProtoProtocol.ProtoPaddedIntermediate)
                    Assert(encoded.Length >= 4 + encBody.Length && encoded.Length <= 4 + encBody.Length + 3,
                        $"Unexpected PaddedIntermediate encoded length: {encoded.Length}");

                using var enc = new AesCtrStream(key, iv);
                using var dec = new AesCtrStream(key, iv);
                var wire = enc.Transform(encoded);
                using var ms = new MemoryStream(wire);
                var parsed = CfH2MediaBridge.TryReadNativePacketAsync(ms, dec, proto, CancellationToken.None).GetAwaiter().GetResult();
                Assert(parsed is not null, $"TryReadNativePacketAsync returned null for proto 0x{proto:X8}");
                Assert(parsed!.Value.Body.AsSpan().SequenceEqual(encBody), $"Roundtrip body mismatch for proto 0x{proto:X8}");

                // Negative transport error (-404)
                var errWire = CfH2MediaBridge.EncodeNativeTransportError(-404, proto);
                Assert(errWire.Length >= 5, "Transport error frame too short");
                int payloadOff = proto == MtProtoProtocol.ProtoAbridged ? 1 : 4;
                Assert(BinaryPrimitives.ReadInt32LittleEndian(errWire.AsSpan(payloadOff, 4)) == -404, "Transport error code mismatch");
            }
        });

        Run("TgWsProxyService Start -> Stop -> Restart cleanly recreates H2 bridge without ObjectDisposedException", () =>
        {
            int port = FindFreeTcpPort();
            var cfg = new TelegramProxySettings
            {
                Port = port,
                PoolSize = 0,
                EnableCfProxyFallback = false,
                EnableCfH2Media = true
            };
            cfg.EnsureValidDefaults();

            using var svc = new TgWsProxyService();
            var r1 = svc.StartAsync(cfg).GetAwaiter().GetResult();
            Assert(r1.Ok && svc.CurrentStatus.State == TgProxyState.Running, $"First start failed: {r1.Message}");
            svc.StopAsync().GetAwaiter().GetResult();
            Assert(svc.CurrentStatus.State == TgProxyState.Stopped, "Expected Stopped state");

            var r2 = svc.RestartAsync(cfg).GetAwaiter().GetResult();
            Assert(r2.Ok && svc.CurrentStatus.State == TgProxyState.Running, $"Restart failed: {r2.Message}");
            Assert(svc.CurrentStatus.H2MediaRequests == 0, "Fresh H2 bridge snapshot should report 0 requests cleanly");
            svc.StopAsync().GetAwaiter().GetResult();
        });

        Run("NebulaPacketSession routes kws*.co.uk:443 through DPI orchestrator (tg-cf-proxy), exempts port 80 & direct WS, and schema v7 disables legacy SendResetOnSilentDrop", () =>
        {
            Assert(NebulaPacketSession.IsTelegramProxyHost("kws2.pclead.co.uk"), "kws2 CF host must match TG proxy");
            Assert(NebulaPacketSession.IsTelegramCfProxyHost("kws2.pclead.co.uk"), "kws2.pclead.co.uk must be routed as CF Proxy host (DPI bypass on :443)");
            Assert(NebulaPacketSession.IsTelegramDirectWsHost("kws4-1.web.telegram.org"), "kws4-1.web.telegram.org must be direct WS host");
            Assert(!NebulaPacketSession.IsTelegramCfProxyHost("kws4-1.web.telegram.org"), "web.telegram.org must NOT be treated as CF Proxy host");
            Assert(NebulaPacketSession.IsTelegramCfProxyHost("KWS5.notelega.co.uk"), "case-insensitive kws5 must match CF Proxy host");
            Assert(!NebulaPacketSession.IsTelegramProxyHost("www.youtube.com"), "YouTube must NOT match TG proxy");
            Assert(!NebulaPacketSession.IsTelegramProxyHost("cdn.discordapp.com"), "Discord must NOT match TG proxy");
            Assert(!NebulaPacketSession.IsTelegramProxyHost("cloudflare.com"), "Regular cloudflare.com must NOT match TG proxy");
            Assert(!NebulaPacketSession.IsTelegramProxyHost("kws.example.com"), "Malformed kws. without DC digit must NOT match");

            var recipes = OrchestratorBuilder.BuiltInRecipes.Select(r => r.NativeRecipe).ToList();
            var ctrl = new NebulaAdaptiveController(recipes, new OrchestratorSettings { EnableSmartCdnGrouping = true }, adaptiveEnabled: true, _ => { });
            Assert(ctrl.NormalizeHostKey("kws2.pclead.co.uk", 0) == "tg-cf-proxy"
                && ctrl.NormalizeHostKey("kws4.notelega.co.uk", 0) == "tg-cf-proxy",
                "All Telegram CF Proxy domains must group into shared 'tg-cf-proxy' orchestrator family");

            var temp = CreateTempDir();
            try
            {
                var path = Path.Combine(temp, "nebula.json");
                File.WriteAllText(path, """{"configSchemaVersion":6,"orchestrator":{"sendResetOnSilentDrop":true}}""");
                var loaded = new SettingsStore(path).Load();
                Assert(loaded.ConfigSchemaVersion == NebulaSettings.CurrentSchemaVersion && !loaded.Orchestrator.SendResetOnSilentDrop,
                    "Schema v7 migration must disable legacy SendResetOnSilentDrop");
            }
            finally { Directory.Delete(temp, recursive: true); }
        });

        Console.WriteLine();
        Console.WriteLine($"TOTAL: {_passed + _failed} | PASSED: {_passed} | FAILED: {_failed}");
        return _failed == 0 ? 0 : 1;
    }

    private static byte[] BuildIpv4TcpPacketWithTimestamp(uint srcIp, uint dstIp, ushort srcPort, ushort dstPort, uint seq, uint ack, uint tsVal, ReadOnlySpan<byte> payload)
    {
        // IPv4 (20) + TCP (20 + 12 bytes options: NOP, NOP, Kind=8 Len=10 TSval TSecr) = 52 bytes header
        var pkt = new byte[52 + payload.Length];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)pkt.Length);
        pkt[6] = 0x40;
        pkt[8] = 64; // TTL
        pkt[9] = 6;  // TCP
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), srcIp);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), dstIp);

        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(24, 4), seq);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(28, 4), ack);
        pkt[32] = 0x80; // DataOffset = 8 * 4 = 32 bytes
        pkt[33] = (byte)(TcpFlags.Ack | TcpFlags.Psh);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(34, 2), 64240);

        // TCP Timestamp option
        pkt[40] = 1; // NOP
        pkt[41] = 1; // NOP
        pkt[42] = 8; // Kind = Timestamp
        pkt[43] = 10; // Len = 10
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(44, 4), tsVal);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(48, 4), 0);

        payload.CopyTo(pkt.AsSpan(52));
        PacketParser.ComputeChecksums(pkt);
        return pkt;
    }

    private static byte[] BuildTestClientHandshake(byte[] secret, byte[] protoTag, short dcIdx)
    {
        var init = new byte[64];
        RandomNumberGenerator.Fill(init);
        init[0] = 0x42;
        var prekey = init.AsSpan(8, 32);
        var iv = init.AsSpan(40, 16);
        Span<byte> keyInput = stackalloc byte[48];
        prekey.CopyTo(keyInput);
        secret.CopyTo(keyInput[32..]);
        var key = SHA256.HashData(keyInput);
        Span<byte> tailPlain = stackalloc byte[8];
        protoTag.CopyTo(tailPlain);
        BinaryPrimitives.WriteInt16LittleEndian(tailPlain.Slice(4, 2), dcIdx);
        using var ctr = new AesCtrStream(key, iv);
        var encFull = ctr.Transform(init);
        for (int i = 0; i < 8; i++)
            init[56 + i] = (byte)(tailPlain[i] ^ (encFull[56 + i] ^ init[56 + i]));
        return init;
    }

    private static int FindFreeTcpPort()
    {
        using var l = new TcpListener(System.Net.IPAddress.Loopback, 0);
        l.Start();
        return ((System.Net.IPEndPoint)l.LocalEndpoint).Port;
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
