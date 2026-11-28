package app.spektr.smartdns.xray;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import app.spektr.smartdns.xray.SeedVlessCatalog;
import app.spektr.smartdns.xray.NodeSelector;
import app.spektr.smartdns.xray.TrafficStatsParser;
import app.spektr.smartdns.xray.VlessNode;
import app.spektr.smartdns.xray.VlessUriParser;
import app.spektr.smartdns.xray.XrayConfigBuilder;

/**
 * JVM self-test for the v2.0 Xray core: parser, SNI sanitizer, seed catalog,
 * config builder, watchdog stats parser, and optional `xray run -test`
 * validation of every generated config when a Linux Xray binary is present.
 */
public final class XraySelfTest {

    private static int checks = 0;
    private static int fails = 0;

    public static void main(String[] args) throws Exception {
        System.out.println("=== SPEKTR v3.0.2 XRAY CORE SELF-TEST ===");

        // ---------- 1. SNI sanitizer ----------
        check(VlessUriParser.isSniSafe("www.microsoft.com"), "SNI microsoft allowed");
        check(VlessUriParser.isSniSafe("www.cloudflare.com"), "SNI cloudflare allowed");
        check(VlessUriParser.isSniSafe("tgnl.blog-forme.ru"), "RU whitelist masking on foreign IP allowed");
        check(!VlessUriParser.isSniSafe("bait.rkn.gov.ru"), "*rkn* bait rejected");
        check(!VlessUriParser.isSniSafe("cdn.example.ir"), ".ir bait rejected");
        check(!VlessUriParser.isSniSafe("1.2.3.4"), "IP SNI rejected");
        check(!VlessUriParser.isSniSafe("zapret-cdn.com"), "zapret bait rejected");

        // ---------- 2. URI parsing ----------
        VlessNode reality = VlessUriParser.parse(
                "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@node1.example.net:443"
                        + "?encryption=none&flow=xtls-rprx-vision&type=raw&security=reality&fp=chrome"
                        + "&pbk=SYNTHETICpbkKEYnotREALx0123456789abcdef&sni=www.microsoft.com"
                        + "&sid=0000aaaa1111bbbb#%F0%9F%87%AF%F0%9F%87%B5%20JP%20reality-0048", "test");
        check(reality != null, "REALITY URI parsed");
        check(reality != null && "node1.example.net".equals(reality.address), "address parsed");
        check(reality != null && reality.port == 443, "port parsed");
        check(reality != null && "tcp".equals(reality.network), "type=raw normalized to tcp");
        check(reality != null && reality.isReality(), "security=reality");
        check(reality != null && reality.isVision(), "flow=xtls-rprx-vision");
        check(reality != null && "JP".equals(reality.countryCode), "country from emoji flag = JP");

        VlessNode xhttp = VlessUriParser.parse(
                "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@node3.example.net:443?type=xhttp"
                        + "&security=reality&fp=firefox&pbk=SYNTHETICpbkKEYnotREALy0123456789abcdef"
                        + "&sid=2222cccc3333dddd&sni=n3.fernstatic.com&mode=auto&encryption=none#NL-xhttp", "test");
        check(xhttp != null && "xhttp".equals(xhttp.network), "xhttp network parsed");
        check(xhttp != null && "NL".equals(xhttp.countryCode), "country from 'NL-xhttp' prefix");

        VlessNode splithttp = VlessUriParser.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=splithttp"
                        + "&security=reality&pbk=KEY&sni=www.bing.com&sid=ab#X", "test");
        check(splithttp != null && "xhttp".equals(splithttp.network), "splithttp -> xhttp");

        check(VlessUriParser.parse("vless://uuid@1.2.3.4:443?security=reality&sni=evil.rkn.ru&pbk=K", "t") == null,
                "bait SNI node dropped by parser");
        check(VlessUriParser.parse("vless://uuid@1.2.3.4:443?security=reality&sni=ok.com", "t") == null,
                "REALITY without pbk dropped");

        VlessNode trojan = VlessUriParser.parse(
                "trojan://pa%3Ass@tg.example.com:8443?security=tls&sni=tg.example.com&type=ws&path=%2Fws#TG", "test");
        check(trojan != null && "trojan".equals(trojan.protocol), "trojan parsed");
        check(trojan != null && "pa:ss".equals(trojan.uuidOrPassword), "trojan password URL-decoded");
        check(trojan != null && "ws".equals(trojan.network) && "/ws".equals(trojan.path), "trojan ws path");

        String ssB64 = java.util.Base64.getEncoder().encodeToString(
                "chacha20-ietf-poly1305:secretpass".getBytes(StandardCharsets.UTF_8));
        VlessNode ss = VlessUriParser.parse("ss://" + ssB64 + "@1.2.3.4:8388#SS", "test");
        check(ss != null && "shadowsocks".equals(ss.protocol), "ss parsed");
        check(ss != null && ss.uuidOrPassword.startsWith("chacha20-ietf-poly1305:"), "ss method:password");

        check(VlessUriParser.parse("http://example.com", "t") == null, "non-proxy URI ignored");
        check(VlessUriParser.parse("", "t") == null, "empty line ignored");

        // ---------- 3. Seed catalog ----------
        List<VlessNode> seeds = SeedVlessCatalog.getSeedNodes();
        System.out.println("[INFO] Seed catalog: " + seeds.size() + " nodes");
        check(seeds.size() >= 20, "seed catalog has >= 20 verified nodes");
        Set<String> countries = new HashSet<>();
        for (VlessNode n : seeds) {
            if (!n.countryCode.isEmpty()) countries.add(n.countryCode);
            check(n.isReality(), "seed is REALITY: " + n.address);
            check(VlessUriParser.isSniSafe(n.sni), "seed SNI safe: " + n.sni);
        }
        System.out.println("[INFO] Seed countries: " + countries);
        check(countries.contains("JP") && countries.contains("HK") && countries.contains("SG")
                && countries.contains("DE") && countries.contains("NL"), "multi-country coverage JP/HK/SG/DE/NL");

        // ---------- 4. Config builder ----------
        XrayConfigBuilder.Options opt = new XrayConfigBuilder.Options();
        String config = XrayConfigBuilder.build(seeds.get(0), opt);
        check(config.contains("\"tun\""), "config has tun inbound");
        check(config.contains("10808"), "config has SOCKS5 bridge 10808");
        check(config.contains("10809"), "config has HTTP bridge 10809");
        check(config.contains("xtls-rprx-vision"), "vision flow in outbound");
        check(config.contains("\"realitySettings\""), "realitySettings present");
        check(config.contains("finalmask"), "DPI fragment applied inside tunnel (finalmask)");
        check(config.contains("\"block\""), "QUIC blocker outbound present");
        check(config.contains("149.154.160.0/20"), "Telegram CIDR present");
        check(config.contains(".onion"), ".onion routing present");
        check(config.contains("regexp:.*\\\\.ru$") || config.contains("regexp:.*\\.ru$"), ".ru split-bypass present");
        check(config.contains("dns-out"), "dns-out present");
        check(config.contains("https://dns.commonnet.work/dns-query"),
                "Super-mode has CommonNet DoH candidate for Gemini-specific DNS");
        check(config.contains("80.85.156.84"), "CommonNet DoH has static bootstrap to avoid DNS loop");
        check(config.contains("domain:robinfrontend-pa.googleapis.com"),
                "Gemini app backend is explicitly covered");
        check(!config.contains("\"domain:googleapis.com\"")
                        && !config.contains("\"domain:gstatic.com\"")
                        && !config.contains("\"domain:googleusercontent.com\""),
                "Gemini DNS/routing does not capture shared Google suffixes");
        check(!config.contains("geosite:") && !config.contains("geoip:"), "no .dat geo dependencies");
        String probeConfig = XrayConfigBuilder.buildProbeConfig(seeds.get(0));
        check(probeConfig.contains("\"dns\"") && probeConfig.contains("1.1.1.1/dns-query"),
                "node probes use the same encrypted DNS set as the VPN");

        List<String> tags = XrayConfigBuilder.collectOutboundTags(config);
        Set<String> declared = new HashSet<>(XrayConfigBuilder.collectDeclaredOutboundTags(config));
        System.out.println("[INFO] Declared outbounds: " + declared);
        check(declared.contains("proxy-a") && declared.contains("direct")
                        && declared.contains("dns-out") && declared.contains("block"),
                "core outbounds declared");
        for (String t : tags) check(declared.contains(t), "routing tag declared: " + t);

        // Every seed must produce a structurally valid config.
        for (VlessNode n : seeds) {
            String c = XrayConfigBuilder.build(n, opt);
            check(c.contains("\"vnext\"") && c.contains("streamSettings"), "config for " + n.displayName());
        }

        // ---------- 5. Watchdog stats parser ----------
        long[] st = TrafficStatsParser.parse("proxy,uplink,1234;proxy,downlink,5678;direct,uplink,9;");
        check(st[0] == 1234L && st[1] == 5678L, "stats parser uplink/downlink");
        long[] empty = TrafficStatsParser.parse("");
        check(empty[0] == 0L && empty[1] == 0L, "stats parser empty");
        long[] garbage = TrafficStatsParser.parse("garbage;;proxy,x,notanumber;");
        check(garbage[0] == 0L && garbage[1] == 0L, "stats parser garbage-safe");

        // ---------- 5b. Extra protocols (vmess / hysteria2 / tuic / wireguard) ----------
        String vmessJson = "{\"v\":\"2\",\"ps\":\"VM Test\",\"add\":\"1.2.3.4\",\"port\":\"443\","
                + "\"id\":\"11111111-1111-1111-1111-111111111111\",\"net\":\"ws\",\"path\":\"/ws\","
                + "\"host\":\"cdn.example.com\",\"tls\":\"tls\",\"sni\":\"cdn.example.com\"}";
        String vmessUri = "vmess://" + java.util.Base64.getEncoder()
                .encodeToString(vmessJson.getBytes(StandardCharsets.UTF_8));
        VlessNode vm = VlessUriParser.parse(vmessUri, "test");
        check(vm != null && "vmess".equals(vm.protocol), "vmess parsed");
        check(vm != null && "1.2.3.4".equals(vm.address) && vm.port == 443, "vmess add/port");
        check(vm != null && "ws".equals(vm.network) && "/ws".equals(vm.path), "vmess ws path");

        VlessNode hy2 = VlessUriParser.parse(
                "hysteria2://secretpass@hy.example.com:443?sni=hy.example.com&obfs=salamander"
                        + "&obfs-password=xyz#HY", "test");
        check(hy2 != null && "hysteria2".equals(hy2.protocol), "hysteria2 parsed");
        check(hy2 != null && "salamander".equals(hy2.obfsType), "hysteria2 obfs");

        VlessNode tuic = VlessUriParser.parse(
                "tuic://uuid-1:pwd@tuic.example.com:443?congestion_control=bbr&alpn=h3"
                        + "&sni=tuic.example.com#TU", "test");
        check(tuic != null && "tuic".equals(tuic.protocol), "tuic parsed");
        check(tuic != null && "bbr".equals(tuic.congestionControl), "tuic congestion control");

        String wgPriv = randomWgKey();
        String wgPub = randomWgKey();
        VlessNode wg = VlessUriParser.parse(
                "wireguard://" + wgPriv + "@wg.example.com:51820?publickey=" + wgPub
                        + "&address=10.0.0.2/32&reserved=1,2,3#WG", "test");
        check(wg != null && "wireguard".equals(wg.protocol), "wireguard parsed");
        check(wg != null && "10.0.0.2/32".equals(wg.wgLocalAddress), "wireguard address");

        // Xray builds outbounds only for protocols it really implements.
        check(vm != null && vm.isSupportedByXray(), "vmess supported by Xray");
        check(wg != null && wg.isSupportedByXray(), "wireguard supported by Xray");
        check(hy2 != null && !hy2.isSupportedByXray(), "hysteria2 correctly rejected (sing-box only)");
        check(tuic != null && !tuic.isSupportedByXray(), "tuic correctly rejected (sing-box only)");
        for (VlessNode n : new VlessNode[]{vm, wg}) {
            if (n == null) continue;
            String c = XrayConfigBuilder.build(n, opt);
            check(c.contains("\"outbounds\""), "config builds for " + n.protocol);
        }
        // WireGuard/TUIC/hysteria2 nodes have no TCP TLS stream — the generated
        // streamSettings must not confuse the core. (Validated natively below.)

        // ---------- 5c. Node ladder + balancer ----------
        List<VlessNode> ladder = new java.util.ArrayList<VlessNode>();
        for (int i = 0; i < 4 && i < seeds.size(); i++) ladder.add(seeds.get(i));
        String ladderCfg = XrayConfigBuilder.build(ladder, opt);
        check(ladderCfg.contains("\"proxy-a\"") && ladderCfg.contains("\"proxy-d\""),
                "ladder declares proxy-a..proxy-d");
        check(ladderCfg.contains("\"balancerTag\":\"auto\""), "balancer rule present");
        check(ladderCfg.contains("\"leastPing\""), "leastPing strategy present");
        check(ladderCfg.contains("\"observatory\""), "observatory present");
        check(ladderCfg.contains("\"routeOnly\":false"), "sniffing routeOnly=false (domain rules win)");
        check(!ladderCfg.contains("\"dpi-fragment\""), "no direct dpi-fragment outbound (v2.0 bug)");
        check(ladderCfg.contains("\"finalmask\""), "finalmask fragmentation inside tunnel");

        // Telegram must be covered by domains AND raw DC CIDRs
        check(ladderCfg.contains("149.154.160.0/20") && ladderCfg.contains("91.108.56.0/22"),
                "telegram DC CIDRs routed");
        check(ladderCfg.contains("domain:telegram.org"), "telegram domain routed");
        check(ladderCfg.contains("domain:web.telegram.org"), "telegram web has explicit route");
        check(ladderCfg.contains("domain:t.me"), "telegram links have explicit route");
        check(ladderCfg.contains("domain:youtube.com"), "youtube domain explicitly routed");
        check(ladderCfg.contains("domain:youtubei.googleapis.com"), "YouTube Android API avoids Gemini catch-all");
        check(ladderCfg.contains("domain:youtubeembeddedplayer.googleapis.com"), "YouTube embed API route is explicit");
        check(ladderCfg.contains("domain:gemini.google.com"), "Gemini has explicit route");
        check(ladderCfg.contains("domain:robinfrontend-pa.googleapis.com"), "Gemini backend route is explicit");
        check(!ladderCfg.contains("\"domain:googleapis.com\""), "no broad Google APIs rule can steal YouTube API");
        check(!opt.blockQuicEnabled, "QUIC is carried through the proxy by default, not blackholed");

        // Service pools are intentionally distinct: a node that only answers
        // gstatic must not be eligible for Telegram or Gemini.
        XrayConfigBuilder.Options serviceOpt = new XrayConfigBuilder.Options();
        serviceOpt.telegramAppNodes = java.util.Arrays.asList(ladder.get(0), ladder.get(1));
        serviceOpt.telegramWebNodes = java.util.Arrays.asList(ladder.get(1), ladder.get(2));
        serviceOpt.youtubeNodes = java.util.Arrays.asList(ladder.get(0), ladder.get(3));
        serviceOpt.geminiNodes = java.util.Arrays.asList(ladder.get(0), ladder.get(1));
        serviceOpt.chatgptNodes = java.util.Arrays.asList(ladder.get(0), ladder.get(2));
        String serviceCfg = XrayConfigBuilder.build(ladder, serviceOpt);
        check(serviceCfg.contains("\"balancerTag\":\"tg-app\""), "Telegram app has dedicated balancer");
        check(serviceCfg.contains("\"balancerTag\":\"tg-web\""), "Telegram Web has dedicated balancer");
        check(serviceCfg.contains("\"balancerTag\":\"youtube\""), "YouTube has dedicated balancer");
        check(serviceCfg.contains("\"balancerTag\":\"gemini\""), "Gemini has dedicated balancer");
        check(serviceCfg.contains("\"balancerTag\":\"chatgpt\""), "ChatGPT has dedicated balancer");
        XrayConfigBuilder.Options singletonOpt = new XrayConfigBuilder.Options();
        singletonOpt.telegramAppNodes = java.util.Collections.singletonList(ladder.get(0));
        String singletonCfg = XrayConfigBuilder.build(ladder, singletonOpt);
        check(singletonCfg.contains("\"balancerTag\":\"tg-app\""), "single-node service pool still balances");
        check(singletonCfg.contains("\"fallbackTag\":\"auto\""), "service pool falls back to a healthy general node");
        List<VlessNode> eightNodes = new java.util.ArrayList<VlessNode>(seeds.subList(0, 8));
        XrayConfigBuilder.Options eightOpt = new XrayConfigBuilder.Options();
        eightOpt.telegramAppNodes = java.util.Arrays.asList(eightNodes.get(6), eightNodes.get(7));
        eightOpt.telegramWebNodes = java.util.Arrays.asList(eightNodes.get(4), eightNodes.get(5));
        eightOpt.youtubeNodes = java.util.Arrays.asList(eightNodes.get(0), eightNodes.get(1));
        eightOpt.geminiNodes = java.util.Arrays.asList(eightNodes.get(6), eightNodes.get(7));
        eightOpt.chatgptNodes = java.util.Arrays.asList(eightNodes.get(0), eightNodes.get(7));
        String eightCfg = XrayConfigBuilder.build(eightNodes, eightOpt);
        check(eightCfg.contains("\"proxy-h\""), "service pools support eight proxy outbounds");

        // NodeSelector must isolate endpoints even when a node passes gstatic.
        List<VlessNode> syntheticCandidates = java.util.Arrays.asList(reality, xhttp, splithttp);
        NodeSelector.setProber((cfg, url) -> {
            boolean a = cfg.contains("node1.example.net");
            boolean b = cfg.contains("node3.example.net");
            boolean c = cfg.contains("example.com");
            if (url.contains("gstatic")) return 20L;
            if (url.contains("youtube")) return 30L;
            if (url.contains("telegram.org") && !url.contains("web.telegram.org")) return a ? 25L : -1L;
            if (url.contains("web.telegram.org")) return b ? 25L : -1L;
            if (url.contains("gemini.google.com")) return b ? 35L : -1L;
            if (url.contains("chatgpt.com")) return c ? 35L : -1L;
            return -1L;
        });
        NodeSelector.Selection simulated = NodeSelector.selectForServices(
                syntheticCandidates, 8, 3000L, null);
        NodeSelector.setProber(null);
        check(simulated.telegramAppNodes.contains(reality), "selector isolates Telegram-app-good node");
        check(simulated.telegramWebNodes.contains(xhttp), "selector isolates Telegram-web-good node");
        check(simulated.geminiNodes.contains(xhttp), "selector isolates Gemini-good node");
        check(simulated.chatgptNodes.contains(splithttp), "selector preserves ChatGPT-good node");

        // ---------- 5d. Tor outbound ----------
        XrayConfigBuilder.Options torOpt = new XrayConfigBuilder.Options();
        torOpt.torEnabled = true;
        String torCfg = XrayConfigBuilder.build(ladder, torOpt);
        check(torCfg.contains("\"tag\":\"tor\""), "tor outbound declared when enabled");
        check(torCfg.contains(".onion"), "onion rule present");
        List<String> torTags = XrayConfigBuilder.collectOutboundTags(torCfg);
        check(torTags.contains("tor"), "onion traffic goes to tor outbound");

        // ---------- 6. Optional: validate with real Xray binary ----------
        String xrayBin = System.getenv("XRAY_BIN");
        if (xrayBin != null && new File(xrayBin).canExecute()) {
            int validated = 0;
            int nativeConfigsValidated = 0;
            File tmpDir = new File(System.getProperty("java.io.tmpdir"), "spektr-xray-selftest");
            tmpDir.mkdirs();
            for (VlessNode n : seeds) {
                File f = new File(tmpDir, "cfg_" + validated + ".json");
                try (FileOutputStream fos = new FileOutputStream(f)) {
                    fos.write(XrayConfigBuilder.build(n, opt).getBytes(StandardCharsets.UTF_8));
                }
                Process p = new ProcessBuilder(xrayBin, "run", "-test", "-c", f.getAbsolutePath())
                        .redirectErrorStream(true).start();
                String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                int code = p.waitFor();
                check(code == 0 && !out.contains("failed"), "xray run -test: " + n.displayName()
                        + (code == 0 ? "" : " -> " + out.trim()));
                if (code == 0 && !out.contains("failed")) nativeConfigsValidated++;
                validated++;
            }
            // Extra: ladder, tor, and every extra-protocol config
            String[] extraNames = {"ladder-4nodes", "service-aware-ladder", "service-aware-singleton", "service-aware-ladder-8nodes", "probe-doh", "ladder-tor", "vmess", "hysteria2", "tuic", "wireguard"};
            String[] extraCfgs = {
                    ladderCfg, serviceCfg, singletonCfg, eightCfg, probeConfig, torCfg,
                    vm != null && vm.isSupportedByXray() ? XrayConfigBuilder.build(vm, opt) : "{}",
                    "{}", // hysteria2 is sing-box only — Xray must never see it
                    "{}", // tuic is sing-box only
                    wg != null && wg.isSupportedByXray() ? XrayConfigBuilder.build(wg, opt) : "{}"
            };
            for (int k = 0; k < extraNames.length; k++) {
                if ("{}".equals(extraCfgs[k])) continue;
                File f = new File(tmpDir, "extra_" + extraNames[k] + ".json");
                try (FileOutputStream fos = new FileOutputStream(f)) {
                    fos.write(extraCfgs[k].getBytes(StandardCharsets.UTF_8));
                }
                Process p = new ProcessBuilder(xrayBin, "run", "-test", "-c", f.getAbsolutePath())
                        .redirectErrorStream(true).start();
                String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                int code = p.waitFor();
                check(code == 0, "xray run -test [" + extraNames[k] + "]"
                        + (code == 0 ? "" : " -> " + out.trim()));
                if (code == 0) nativeConfigsValidated++;
            }
            System.out.println("[INFO] Validated " + nativeConfigsValidated + " configs with native xray -test");
        } else {
            System.out.println("[INFO] XRAY_BIN not set — skipping native xray -test validation");
        }

        System.out.println("----------------------------------------");
        System.out.println("Checks: " + checks + "   Failures: " + fails);
        if (fails > 0) {
            System.out.println("=== XRAY SELF-TEST FAILED ===");
            System.exit(1);
        }
        System.out.println("=== XRAY SELF-TEST PASSED 100% ===");
    }

    /** A syntactically valid WireGuard key (32 random bytes, base64). */
    private static String randomWgKey() {
        byte[] k = new byte[32];
        new java.security.SecureRandom().nextBytes(k);
        return java.util.Base64.getEncoder().encodeToString(k);
    }

    private static void check(boolean cond, String label) {
        checks++;
        if (cond) {
            System.out.println("[OK] " + label);
        } else {
            fails++;
            System.out.println("[FAIL] " + label);
        }
    }
}
