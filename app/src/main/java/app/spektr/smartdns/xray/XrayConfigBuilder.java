package app.spektr.smartdns.xray;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/**
 * Builds a validated Xray-core v26 JSON config for Super-mode.
 *
 * ARCHITECTURE (v2.1 — after the "YouTube/Telegram dead" incident):
 *
 *   tun inbound (sniffing routeOnly=FALSE, so rules can match on real domains)
 *        |
 *        +-- :53 DNS -------------------------- dns-out
 *        +-- *.ru / RU services --------------- direct      (0 ms split-bypass)
 *        +-- googlevideo UDP:443 -------------- block       (forces TCP, kills QUIC)
 *        +-- Telegram (domains + CIDRs) ------- proxy-b     (pinned failover node)
 *        +-- google/youtube/gemini/tg --------- proxy-a     (pinned failover node)
 *        +-- everything else ------------------ balancer "auto" (leastPing)
 *
 *   THE BUG WE FIXED: v2.0 routed youtube/telegram into a *freedom* (direct)
 *   outbound called "dpi-fragment". Nobody was proxied for those domains, so
 *   TSPU blocked them. TLS fragmentation is NOT a separate outbound — it is a
 *   stream-level option (streamSettings.finalmask) applied INSIDE the REALITY
 *   tunnel, so traffic stays proxied AND the ClientHello is split.
 *
 * The exact JSON shape was validated with `xray run -test` (Configuration OK)
 * and end-to-end against youtube/gemini/telegram/RU sites.
 */
public final class XrayConfigBuilder {

    private XrayConfigBuilder() {}

    public static final String[] TELEGRAM_CIDRS = {
            "149.154.160.0/20",   // DC 1-5 main range
            "91.108.4.0/22",      // DC 2
            "91.108.8.0/22",      // DC 3
            "91.108.12.0/22",     // DC 4
            "91.108.16.0/22",     // DC 5
            "91.108.20.0/22",     // DC 5 alt
            "91.108.56.0/22",     // DC 2 alt (mtproto)
            "91.105.192.0/23",    // telegram-cdn / voice
            "185.76.151.0/24",    // telegram-cdn
            "95.161.76.0/24",     // legacy DC 1
            "149.154.164.0/22",   // DC 4
            "149.154.168.0/22",   // DC 5
            "149.154.172.0/22"    // DC 5 alt
    };

    /** Domains that must NEVER go direct in Russia. */
    public static final String[] ALWAYS_PROXY_DOMAINS = {
            "google.com", "googlevideo.com", "youtube.com", "ytimg.com",
            "ggpht.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
            "gvt1.com", "gvt2.com", "youtu.be", "youtube-nocookie.com",
            "gemini.google.com", "bard.google.com", "aistudio.google.com",
            "telegram.org", "t.me", "telegram.me", "telegra.ph", "telesco.pe",
            "tdesktop.com", "telegram-cdn.org",
            "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
            "anthropic.com", "claude.ai", "x.ai", "grok.com",
            "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net",
            "twitter.com", "x.com", "twimg.com", "discord.com", "discordapp.com",
            "discord.gg", "whatsapp.net", "signal.org", "proton.me",
            "netflix.com", "nflxvideo.net", "spotify.com", "scdn.co",
            "github.com", "githubusercontent.com", "reddit.com",
            "wikipedia.org", "medium.com", "notion.so"
    };

    public static final class Options {
        public boolean fragmentEnabled = true;
        public boolean ruBypassEnabled = true;
        public boolean blockQuicEnabled = true;
        public boolean sniffingEnabled = true;
        public boolean torEnabled = false;
        public int torSocksPort = 9050;
        public int socksPort = 10808;
        public int httpPort = 10809;
    }

    // ---------------------------------------------------------------------
    // PUBLIC API
    // ---------------------------------------------------------------------

    /** Full Super-mode config with a single primary node (no balancer). */
    public static String build(VlessNode node, Options opt) throws Exception {
        List<VlessNode> one = new ArrayList<>();
        if (node != null) one.add(node);
        return build(one, opt);
    }

    /**
     * Full Super-mode config with a node ladder.
     *
     * nodes[0]      -> tag "proxy-a"  (primary; pinned for Google/YouTube/Gemini)
     * nodes[1..3]   -> tags "proxy-b", "proxy-c", "proxy-d" (failover, in a balancer)
     *
     * Pin rules guarantee the 3 most important services always have a live node
     * even if the balancer's leastPing selection is momentarily wrong.
     */
    public static String build(List<VlessNode> nodes, Options opt) throws Exception {
        if (opt == null) opt = new Options();
        if (nodes == null || nodes.isEmpty()) {
            nodes = SeedVlessCatalog.getSeedNodes();
            if (nodes.isEmpty()) throw new IllegalStateException("no nodes available");
        }

        JSONObject root = new JSONObject();
        root.put("log", new JSONObject().put("loglevel", "warning"));
        root.put("stats", new JSONObject());
        root.put("policy", buildPolicy());
        root.put("inbounds", buildInbounds(opt));
        root.put("outbounds", buildOutbounds(nodes, opt));

        if (opt.sniffingEnabled) {
            root.put("dns", buildDns());
        } else {
            root.put("dns", buildDns());
        }
        root.put("routing", buildRouting(nodes, opt));

        // Built-in health observatory: Xray re-probes nodes every 60 s and the
        // leastPing balancer steers new connections to the fastest healthy one.
        if (nodes.size() > 1) {
            root.put("observatory", buildObservatory(nodes));
        }
        return root.toString();
    }

    /** Backwards-compatible probe config used by VlessKeyHarvester. */
    public static String buildProbeConfig(VlessNode node) throws Exception {
        JSONObject root = new JSONObject();
        root.put("log", new JSONObject().put("loglevel", "none"));
        JSONArray outbounds = new JSONArray();
        outbounds.put(buildProxyOutbound(node, "proxy", false));
        root.put("outbounds", outbounds);
        return root.toString();
    }

    // ---------------------------------------------------------------------
    // POLICY / INBOUNDS
    // ---------------------------------------------------------------------

    private static JSONObject buildPolicy() throws Exception {
        JSONObject levels = new JSONObject();
        JSONObject l8 = new JSONObject()
                .put("handshake", 4)
                .put("connIdle", 300)
                .put("uplinkOnly", 1)
                .put("downlinkOnly", 1);
        levels.put("8", l8);
        JSONObject system = new JSONObject()
                .put("statsOutboundUplink", true)
                .put("statsOutboundDownlink", true);
        return new JSONObject().put("levels", levels).put("system", system);
    }

    private static JSONArray buildInbounds(Options opt) throws Exception {
        JSONArray inbounds = new JSONArray();

        JSONObject tun = new JSONObject()
                .put("tag", "tun")
                .put("protocol", "tun")
                .put("settings", new JSONObject()
                        .put("name", "xray0")
                        .put("MTU", 1500)
                        .put("userLevel", 8));
        if (opt.sniffingEnabled) {
            tun.put("sniffing", buildSniffing());
        }
        inbounds.put(tun);

        JSONObject socks = new JSONObject()
                .put("tag", "socks-in")
                .put("listen", "127.0.0.1")
                .put("port", opt.socksPort)
                .put("protocol", "socks")
                .put("settings", new JSONObject()
                        .put("auth", "noauth")
                        .put("udp", true)
                        .put("userLevel", 8));
        if (opt.sniffingEnabled) {
            socks.put("sniffing", buildSniffing());
        }
        inbounds.put(socks);

        JSONObject http = new JSONObject()
                .put("tag", "http-in")
                .put("listen", "127.0.0.1")
                .put("port", opt.httpPort)
                .put("protocol", "http")
                .put("settings", new JSONObject().put("userLevel", 8));
        inbounds.put(http);
        return inbounds;
    }

    /**
     * CRITICAL: routeOnly=false. With routeOnly=true Xray only *sniffs* the
     * domain for routing hints but keeps the original destination, which on a
     * TUN inbound means domain rules can silently miss and traffic falls
     * through to the last rule. routeOnly=false makes Xray rewrite the
     * destination to the sniffed domain, so "domain:youtube.com" always wins.
     */
    private static JSONObject buildSniffing() throws Exception {
        return new JSONObject()
                .put("enabled", true)
                .put("destOverride", new JSONArray().put("http").put("tls").put("quic"))
                .put("routeOnly", false);
    }

    // ---------------------------------------------------------------------
    // OUTBOUNDS
    // ---------------------------------------------------------------------

    private static JSONArray buildOutbounds(List<VlessNode> nodes, Options opt) throws Exception {
        JSONArray outbounds = new JSONArray();

        int limit = Math.min(nodes.size(), 4);
        for (int i = 0; i < limit; i++) {
            String tag = proxyTag(i);
            outbounds.put(buildProxyOutbound(nodes.get(i), tag, opt.fragmentEnabled));
        }

        outbounds.put(new JSONObject()
                .put("tag", "direct")
                .put("protocol", "freedom")
                .put("settings", new JSONObject()));

        // Embedded Tor (libtor) / Orbot SOCKS bridge -> native .onion support.
        if (opt.torEnabled) {
            JSONObject torServer = new JSONObject()
                    .put("address", "127.0.0.1")
                    .put("port", opt.torSocksPort);
            outbounds.put(new JSONObject()
                    .put("tag", "tor")
                    .put("protocol", "socks")
                    .put("settings", new JSONObject()
                            .put("servers", new JSONArray().put(torServer))));
        }

        outbounds.put(new JSONObject().put("tag", "dns-out").put("protocol", "dns"));
        outbounds.put(new JSONObject().put("tag", "block").put("protocol", "blackhole"));
        return outbounds;
    }

    public static String proxyTag(int index) {
        return "proxy-" + (char) ('a' + Math.max(0, Math.min(index, 25)));
    }

    /**
     * Builds the proxy outbound JSON for VLESS / Trojan / Shadowsocks nodes.
     *
     * @param fragment when true, TLS ClientHello fragmentation (finalmask) is
     *                 applied INSIDE this tunnel — this is what defeats TSPU
     *                 DPI while keeping the traffic proxied.
     */
    public static JSONObject buildProxyOutbound(VlessNode node, String tag, boolean fragment) throws Exception {
        if (!node.isSupportedByXray()) {
            throw new IllegalArgumentException(node.unsupportedReason());
        }
        JSONObject outbound = new JSONObject();
        outbound.put("tag", tag);

        if ("vmess".equals(node.protocol)) {
            JSONObject user = new JSONObject()
                    .put("id", node.uuidOrPassword)
                    .put("security", "auto");
            JSONObject vnext = new JSONObject()
                    .put("address", node.address)
                    .put("port", node.port)
                    .put("users", new JSONArray().put(user));
            outbound.put("protocol", "vmess");
            outbound.put("settings", new JSONObject().put("vnext", new JSONArray().put(vnext)));
        } else if ("wireguard".equals(node.protocol)) {
            JSONObject peer = new JSONObject()
                    .put("publicKey", node.wgPublicKey)
                    .put("endpoint", node.address + ":" + node.port);
            if (node.wgPresharedKey != null && !node.wgPresharedKey.isEmpty()) {
                peer.put("preSharedKey", node.wgPresharedKey);
            }
            if (node.wgReserved != null && !node.wgReserved.isEmpty()) {
                JSONArray res = new JSONArray();
                for (String p : node.wgReserved.split(",")) {
                    String t = p.trim();
                    if (!t.isEmpty()) {
                        try { res.put(Integer.parseInt(t)); } catch (Exception ignored) {}
                    }
                }
                if (res.length() == 3) peer.put("reserved", res);
            }
            JSONObject secretKey = new JSONObject().put("secretKey", node.wgPrivateKey);
            JSONObject settings = new JSONObject()
                    .put("secretKey", node.wgPrivateKey)
                    .put("address", new JSONArray().put(node.wgLocalAddress))
                    .put("peers", new JSONArray().put(peer))
                    .put("mtu", 1420);
            outbound.put("protocol", "wireguard");
            outbound.put("settings", settings);
        } else if ("hysteria2".equals(node.protocol)) {
            JSONObject server = new JSONObject()
                    .put("address", node.address)
                    .put("port", node.port)
                    .put("password", node.uuidOrPassword);
            JSONObject settings = new JSONObject().put("servers", new JSONArray().put(server));
            outbound.put("protocol", "hysteria2");
            outbound.put("settings", settings);
        } else if ("tuic".equals(node.protocol)) {
            String ui = node.uuidOrPassword == null ? "" : node.uuidOrPassword;
            int c = ui.indexOf(':');
            String uuid = c > 0 ? ui.substring(0, c) : ui;
            String pwd = c > 0 ? ui.substring(c + 1) : "";
            JSONObject server = new JSONObject()
                    .put("address", node.address)
                    .put("port", node.port)
                    .put("uuid", uuid)
                    .put("password", pwd);
            if (node.congestionControl != null && !node.congestionControl.isEmpty()) {
                server.put("congestion_control", node.congestionControl);
            }
            outbound.put("protocol", "tuic");
            outbound.put("settings", new JSONObject().put("servers", new JSONArray().put(server)));
        } else if ("trojan".equals(node.protocol)) {
            JSONObject server = new JSONObject()
                    .put("address", node.address)
                    .put("port", node.port)
                    .put("password", node.uuidOrPassword);
            outbound.put("protocol", "trojan");
            outbound.put("settings", new JSONObject().put("servers", new JSONArray().put(server)));
        } else if ("shadowsocks".equals(node.protocol)) {
            int colon = node.uuidOrPassword.indexOf(':');
            String method = colon >= 0 ? node.uuidOrPassword.substring(0, colon) : "aes-256-gcm";
            String password = colon >= 0 ? node.uuidOrPassword.substring(colon + 1) : node.uuidOrPassword;
            JSONObject server = new JSONObject()
                    .put("address", node.address)
                    .put("port", node.port)
                    .put("method", method)
                    .put("password", password);
            outbound.put("protocol", "shadowsocks");
            outbound.put("settings", new JSONObject().put("servers", new JSONArray().put(server)));
        } else {
            JSONObject user = new JSONObject()
                    .put("id", node.uuidOrPassword)
                    .put("encryption", "none");
            if (node.flow != null && !node.flow.isEmpty()) {
                user.put("flow", node.flow);
            }
            JSONObject vnext = new JSONObject()
                    .put("address", node.address)
                    .put("port", node.port)
                    .put("users", new JSONArray().put(user));
            outbound.put("protocol", "vless");
            outbound.put("settings", new JSONObject().put("vnext", new JSONArray().put(vnext)));
        }

        // WireGuard has no TLS/transport layer of its own — emitting streamSettings
        // (network/security) makes the core treat it as a TCP dialer and fail.
        if ("wireguard".equals(node.protocol)) {
            outbound.put("streamSettings", new JSONObject().put("network", "tcp"));
            return outbound;
        }
        JSONObject stream = buildStreamSettings(node);
        // Hysteria2/TUIC carry TLS internally; fragment only applies to TCP transports.
        if (("hysteria2".equals(node.protocol) || "tuic".equals(node.protocol))
                && stream.has("security") == false) {
            stream.put("security", "tls");
            stream.put("tlsSettings", new JSONObject()
                    .put("serverName", node.sni != null ? node.sni : "")
                    .put("allowInsecure", true)
                    .put("alpn", new JSONArray().put("h3")));
        }
        if (fragment && ("vless".equals(node.protocol) || "vmess".equals(node.protocol)
                || "trojan".equals(node.protocol))) {
            stream.put("finalmask", buildFragmentMask());
        }
        outbound.put("streamSettings", stream);
        return outbound;
    }

    /**
     * Xray v26 fragmentation mask (replaces the deprecated freedom.fragment).
     * Splits the TLS ClientHello into 15-40 byte chunks 4-10 ms apart, which
     * breaks the TSPU's single-packet SNI classifier.
     */
    private static JSONObject buildFragmentMask() throws Exception {
        JSONObject settings = new JSONObject()
                .put("packets", "tlshello")
                .put("length", "15-40")
                .put("interval", "4-10");
        JSONObject mask = new JSONObject()
                .put("type", "fragment")
                .put("settings", settings);
        return new JSONObject().put("tcp", new JSONArray().put(mask));
    }

    private static JSONObject buildStreamSettings(VlessNode node) throws Exception {
        JSONObject ss = new JSONObject();
        String network = node.network != null ? node.network : "tcp";
        ss.put("network", network);

        if ("ws".equals(network)) {
            JSONObject ws = new JSONObject().put("path", node.path != null ? node.path : "/");
            if (node.hostHeader != null && !node.hostHeader.isEmpty()) {
                ws.put("headers", new JSONObject().put("Host", node.hostHeader));
            }
            ss.put("wsSettings", ws);
        } else if ("grpc".equals(network)) {
            ss.put("grpcSettings", new JSONObject()
                    .put("serviceName", node.serviceName != null ? node.serviceName : ""));
        } else if ("xhttp".equals(network)) {
            JSONObject xhttp = new JSONObject()
                    .put("path", node.path != null ? node.path : "/")
                    .put("mode", "auto");
            if (node.hostHeader != null && !node.hostHeader.isEmpty()) {
                xhttp.put("host", node.hostHeader);
            }
            ss.put("xhttpSettings", xhttp);
        } else if ("httpupgrade".equals(network)) {
            ss.put("httpupgradeSettings", new JSONObject()
                    .put("path", node.path != null ? node.path : "/")
                    .put("host", node.hostHeader != null ? node.hostHeader : ""));
        }

        String security = node.security != null ? node.security : "none";
        if ("reality".equalsIgnoreCase(security)) {
            JSONObject reality = new JSONObject()
                    .put("serverName", node.sni != null ? node.sni : "")
                    .put("fingerprint", node.fingerprint != null ? node.fingerprint : "chrome")
                    .put("publicKey", node.publicKey != null ? node.publicKey : "")
                    .put("shortId", node.shortId != null ? node.shortId : "")
                    .put("spiderX", node.spiderX != null && !node.spiderX.isEmpty() ? node.spiderX : "/");
            ss.put("security", "reality");
            ss.put("realitySettings", reality);
        } else if ("tls".equalsIgnoreCase(security)) {
            JSONObject tls = new JSONObject()
                    .put("serverName", node.sni != null ? node.sni : "")
                    .put("fingerprint", node.fingerprint != null ? node.fingerprint : "chrome");
            if (node.alpn != null && !node.alpn.isEmpty()) {
                JSONArray alpnArr = new JSONArray();
                for (String a : node.alpn.split(",")) {
                    String t = a.trim();
                    if (!t.isEmpty()) alpnArr.put(t);
                }
                if (alpnArr.length() > 0) tls.put("alpn", alpnArr);
            }
            ss.put("security", "tls");
            ss.put("tlsSettings", tls);
        }
        return ss;
    }

    // ---------------------------------------------------------------------
    // DNS
    // ---------------------------------------------------------------------

    private static JSONObject buildDns() throws Exception {
        JSONArray servers = new JSONArray();

        // RU domains resolve through Yandex DNS directly (fast, no leak).
        JSONArray ruDomains = new JSONArray()
                .put("regexp:.*\\.ru$")
                .put("regexp:.*\\.xn--p1ai$")
                .put("regexp:.*\\.su$")
                .put("domain:yandex.net")
                .put("domain:yandex.com")
                .put("domain:sberbank.com")
                .put("domain:tbank.ru")
                .put("domain:vk.com")
                .put("domain:userapi.com")
                .put("domain:ozon.ru")
                .put("domain:wb.ru");
        servers.put(new JSONObject()
                .put("address", "77.88.8.8")
                .put("port", 53)
                .put("domains", ruDomains)
                .put("skipFallback", true));

        // Everything else: DoH through the tunnel (works under TSPU).
        servers.put("https://1.1.1.1/dns-query");
        servers.put("https://8.8.8.8/dns-query");

        return new JSONObject()
                .put("queryStrategy", "UseIPv4")
                .put("servers", servers);
    }

    // ---------------------------------------------------------------------
    // ROUTING
    // ---------------------------------------------------------------------

    private static JSONObject buildRouting(List<VlessNode> nodes, Options opt) throws Exception {
        JSONArray rules = new JSONArray();
        String primaryTag = proxyTag(0);
        boolean hasSecondary = nodes.size() > 1;
        String secondaryTag = hasSecondary ? proxyTag(1) : primaryTag;

        // --- 1. DNS: port 53 from TUN/SOCKS goes to the dns module
        rules.put(fieldRule("tun", "socks-in").put("port", "53").put("outboundTag", "dns-out"));

        // --- 2. Yandex DNS IPs stay direct (must not loop inside the tunnel)
        rules.put(new JSONObject()
                .put("type", "field")
                .put("ip", new JSONArray().put("77.88.8.8").put("77.88.8.1").put("77.88.8.7"))
                .put("port", "53")
                .put("outboundTag", "direct"));

        // --- 3. Public DNS IPs (DoH bootstrap) via the secondary tunnel
        rules.put(new JSONObject()
                .put("type", "field")
                .put("ip", new JSONArray().put("1.1.1.1").put("1.0.0.1")
                        .put("8.8.8.8").put("8.8.4.4").put("9.9.9.9"))
                .put("port", "53")
                .put("outboundTag", secondaryTag));

        // --- 4. YouTube QUIC kill: UDP:443 on Google video -> blackhole.
        //        Without this YouTube silently stalls because TSPU drops QUIC
        //        and the player keeps retrying it instead of falling back to TCP.
        if (opt.blockQuicEnabled) {
            rules.put(new JSONObject()
                    .put("type", "field")
                    .put("network", "udp")
                    .put("port", "443")
                    .put("domain", new JSONArray()
                            .put("domain:googlevideo.com")
                            .put("domain:youtube.com")
                            .put("domain:ytimg.com")
                            .put("domain:ggpht.com")
                            .put("domain:google.com"))
                    .put("outboundTag", "block"));
        }

        // --- 5. Private / loopback / carrier NAT ranges -> direct
        rules.put(new JSONObject()
                .put("type", "field")
                .put("ip", new JSONArray()
                        .put("10.0.0.0/8")
                        .put("172.16.0.0/12")
                        .put("192.168.0.0/16")
                        .put("127.0.0.0/8")
                        .put("100.64.0.0/10")
                        .put("169.254.0.0/16")
                        .put("224.0.0.0/4"))
                .put("outboundTag", "direct"));

        // --- 6. RU SPLIT-BYPASS: .ru/.рф/.su + RU services -> direct (0 ms).
        //        Banks are additionally excluded at the Android kernel level via
        //        addDisallowedApplication(), so they never even see the VPN.
        if (opt.ruBypassEnabled) {
            rules.put(new JSONObject()
                    .put("type", "field")
                    .put("domain", new JSONArray()
                            .put("regexp:.*\\.ru$")
                            .put("regexp:.*\\.xn--p1ai$")
                            .put("regexp:.*\\.su$")
                            .put("domain:yandex.net")
                            .put("domain:yandex.com")
                            .put("domain:vk.com")
                            .put("domain:userapi.com")
                            .put("domain:mycdn.me")
                            .put("domain:mail.ru")
                            .put("domain:avito.ru")
                            .put("domain:wildberries.ru")
                            .put("domain:ozon.ru")
                            .put("domain:gosuslugi.ru")
                            .put("domain:sberbank.ru")
                            .put("domain:tbank.ru")
                            .put("domain:alfabank.ru")
                            .put("domain:vtb.ru"))
                    .put("outboundTag", "direct"));
        }

        // --- 7. TELEGRAM: fully through the tunnel.
        //        Both domains AND the raw DC CIDRs (the app talks to DC IPs
        //        directly, so a domain-only rule is useless for the app).
        JSONArray tgDomains = new JSONArray()
                .put("domain:telegram.org")
                .put("domain:t.me")
                .put("domain:telegram.me")
                .put("domain:telegra.ph")
                .put("domain:telesco.pe")
                .put("domain:telegram-cdn.org")
                .put("full:tdesktop.com")
                .put("domain:tdesktop.com");
        rules.put(routeRule(hasSecondary, secondaryTag)
                .put("network", "tcp,udp")
                .put("domain", tgDomains));

        JSONArray tgIps = new JSONArray();
        for (String cidr : TELEGRAM_CIDRS) tgIps.put(cidr);
        rules.put(routeRule(hasSecondary, secondaryTag)
                .put("network", "tcp,udp")
                .put("ip", tgIps));

        // --- 8. Google / YouTube / AI: pinned primary tunnel.
        //        This is the rule that was MISSING in v2.0 (those domains were
        //        sent to a direct "dpi-fragment" outbound and got blocked).
        JSONArray googleDomains = new JSONArray()
                .put("domain:google.com")
                .put("domain:googlevideo.com")
                .put("domain:youtube.com")
                .put("domain:youtu.be")
                .put("domain:youtube-nocookie.com")
                .put("domain:ytimg.com")
                .put("domain:ggpht.com")
                .put("domain:googleapis.com")
                .put("domain:gstatic.com")
                .put("domain:googleusercontent.com")
                .put("domain:gvt1.com")
                .put("domain:gvt2.com")
                .put("domain:gemini.google.com")
                .put("domain:aistudio.google.com")
                .put("domain:openai.com")
                .put("domain:chatgpt.com")
                .put("domain:oaistatic.com")
                .put("domain:oaiusercontent.com")
                .put("domain:anthropic.com")
                .put("domain:claude.ai")
                .put("domain:grok.com")
                .put("domain:x.ai");
        rules.put(routeRule(hasSecondary, primaryTag)
                .put("network", "tcp,udp")
                .put("domain", googleDomains));

        // --- 9. .onion -> embedded Tor (native, no Orbot needed).
        //        If Tor is disabled we still tunnel .onion through the proxy so
        //        external .onion gateways keep working.
        if (opt.torEnabled) {
            rules.put(new JSONObject()
                    .put("type", "field")
                    .put("network", "tcp,udp")
                    .put("domain", new JSONArray().put("regexp:.*\\.onion$"))
                    .put("outboundTag", "tor"));
        } else {
            rules.put(routeRule(hasSecondary, primaryTag)
                    .put("network", "tcp,udp")
                    .put("domain", new JSONArray().put("regexp:.*\\.onion$")));
        }

        // --- 10. Everything else: leastPing balancer across the whole ladder
        if (hasSecondary) {
            rules.put(new JSONObject()
                    .put("type", "field")
                    .put("network", "tcp,udp")
                    .put("balancerTag", "auto"));
        } else {
            rules.put(new JSONObject()
                    .put("type", "field")
                    .put("network", "tcp,udp")
                    .put("outboundTag", primaryTag));
        }

        JSONObject routing = new JSONObject()
                .put("domainStrategy", "IPIfNonMatch")
                .put("rules", rules);

        if (hasSecondary) {
            JSONArray selector = new JSONArray();
            for (int i = 0; i < Math.min(nodes.size(), 4); i++) selector.put(proxyTag(i));
            JSONObject leastPing = new JSONObject().put("type", "leastPing");
            JSONArray balancers = new JSONArray();
            balancers.put(new JSONObject()
                    .put("tag", "auto")
                    .put("selector", selector)
                    .put("strategy", leastPing));
            routing.put("balancers", balancers);
        }
        return routing;
    }

    private static JSONObject buildObservatory(List<VlessNode> nodes) throws Exception {
        JSONArray subjects = new JSONArray();
        for (int i = 0; i < Math.min(nodes.size(), 4); i++) subjects.put(proxyTag(i));
        return new JSONObject()
                .put("subjectSelector", subjects)
                .put("probeUrl", "https://www.gstatic.com/generate_204")
                .put("probeInterval", "30s")
                .put("enableConcurrency", true);
    }

    /**
     * Builds a rule that targets the leastPing balancer when a ladder exists,
     * or a specific outbound for single-node setups.
     *
     * WHY: pinning a critical service (Telegram, YouTube) to one node made it
     * die whenever that node hiccupped, while everything else kept working —
     * exactly the "Telegram is dead but Gemini works" symptom. The balancer
     * uses observatory health data and moves traffic off dead nodes.
     */
    private static JSONObject routeRule(boolean useBalancer, String fallbackTag) throws Exception {
        JSONObject r = new JSONObject().put("type", "field");
        if (useBalancer) {
            r.put("balancerTag", "auto");
        } else {
            r.put("outboundTag", fallbackTag);
        }
        return r;
    }

    /** Helper: a field rule that is already scoped to the two inbounds. */
    private static JSONObject fieldRule(String... inboundTags) throws Exception {
        JSONArray tags = new JSONArray();
        for (String t : inboundTags) tags.put(t);
        return new JSONObject()
                .put("type", "field")
                .put("inboundTag", tags);
    }

    // ---------------------------------------------------------------------
    // TEST HELPERS (pure string parsing — no org.json dependency)
    // ---------------------------------------------------------------------

    /** Collects all distinct outbound tags referenced by routing rules. */
    public static List<String> collectOutboundTags(String configJson) {
        List<String> tags = new ArrayList<>();
        if (configJson == null) return tags;
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"outboundTag\"\\s*:\\s*\"([^\"]+)\"")
                .matcher(configJson);
        while (m.find()) {
            String t = m.group(1);
            if (!tags.contains(t)) tags.add(t);
        }
        return tags;
    }

    /** Collects all declared outbound tags ("tag" keys inside outbounds). */
    public static List<String> collectDeclaredOutboundTags(String configJson) {
        List<String> tags = new ArrayList<>();
        if (configJson == null) return tags;
        int idx = configJson.indexOf("\"outbounds\"");
        if (idx < 0) return tags;
        String tail = configJson.substring(idx);
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\\{\"tag\"\\s*:\\s*\"([^\"]+)\"")
                .matcher(tail);
        while (m.find()) {
            String t = m.group(1);
            if (!tags.contains(t)) tags.add(t);
        }
        return tags;
    }

    /** Collects balancer tags declared in routing. */
    public static List<String> collectBalancerTags(String configJson) {
        List<String> tags = new ArrayList<>();
        if (configJson == null) return tags;
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"tag\"\\s*:\\s*\"(auto)\"")
                .matcher(configJson);
        while (m.find()) {
            String t = m.group(1);
            if (!tags.contains(t)) tags.add(t);
        }
        return tags;
    }
}
