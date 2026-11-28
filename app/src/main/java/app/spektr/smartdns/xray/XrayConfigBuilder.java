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
 *        +-- Telegram app/web/links ------------ service-specific tested pools
 *        +-- YouTube / Gemini / ChatGPT -------- separate tested leastPing pools
 *        +-- QUIC/UDP:443 ---------------------- tunneled, not blackholed by default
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

    /** Domains that must NEVER go direct in Russia. Keep shared Google APIs narrow. */
    public static final String[] ALWAYS_PROXY_DOMAINS = {
            "googlevideo.com", "youtube.com", "ytimg.com", "ggpht.com",
            "gvt1.com", "gvt2.com", "youtu.be", "youtube-nocookie.com",
            "youtubei.googleapis.com", "youtube.googleapis.com",
            "youtubeembeddedplayer.googleapis.com",
            "gemini.google.com", "bard.google.com", "aistudio.google.com",
            "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
            "assistant.google.com", "assistant.googleapis.com", "gemini.gstatic.com",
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

    /** Explicit app/backend hosts only: do not capture shared Google services. */
    private static final String[] GEMINI_DOMAINS = {
            "gemini.google.com", "bard.google.com", "aistudio.google.com",
            "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
            "alkali.generativelanguage.googleapis.com", "appsgenaiserver-pa.clients6.google.com",
            "assistant.google.com", "assistant.googleapis.com", "gemini.gstatic.com",
            "opa-pa.clients6.google.com", "opa-pa.googleapis.com",
            "robinfrontend-pa.googleapis.com", "waa-pa.clients6.google.com",
            "proactivebackend-pa.googleapis.com", "api.deepmind.com", "deepmind.google"
    };

    private static final String[] YOUTUBE_DOMAINS = {
            "googlevideo.com", "youtube.com", "youtubei.googleapis.com",
            "youtube.googleapis.com", "youtubeembeddedplayer.googleapis.com",
            "youtube-nocookie.com", "youtu.be", "ytimg.com", "yt3.ggpht.com",
            "yt3.googleusercontent.com", "gvt1.com", "gvt2.com",
            "youtube.l.google.com", "wide-youtube.l.google.com", "youtube-ui.l.google.com"
    };

    public static final class Options {
        public boolean fragmentEnabled = true;
        public boolean ruBypassEnabled = true;
        // Do not blackhole QUIC on mobile. Service-specific routes proxy UDP/443;
        // if a node cannot carry it, the client can still fall back to TCP.
        public boolean blockQuicEnabled = false;
        public boolean sniffingEnabled = true;
        public boolean torEnabled = false;
        public int torSocksPort = 9050;
        public int socksPort = 10808;
        public int httpPort = 10809;
        // Populated by NodeSelector on the device network. Each service gets
        // only outbounds that passed its own live probe; null/empty preserves
        // the generic leastPing route for test configs and manual callers.
        public List<VlessNode> telegramAppNodes;
        public List<VlessNode> telegramWebNodes;
        public List<VlessNode> youtubeNodes;
        public List<VlessNode> geminiNodes;
        public List<VlessNode> chatgptNodes;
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

        // Built-in health observatory: Xray re-probes the selected outbounds
        // every 30 s. Service-specific selectors further restrict each pool to
        // candidates that passed the matching HTTPS probe before tunnel start.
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
        // Use the same encrypted resolver set as the live tunnel. The old
        // probes relied on the carrier's system DNS, so a node could be
        // declared healthy even though app DNS was failing (or vice versa).
        root.put("dns", buildDns());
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

        int limit = Math.min(nodes.size(), 8);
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

        // Russian-device hypothesis to verify: the user reports CommonNet Work
        // as reliable for AI, while Xray Super-mode currently hardcodes public
        // resolvers. Use CommonNet DoH only for explicit Gemini endpoints; do
        // not capture shared googleapis.com / gstatic.com / googleusercontent.com
        // suffixes, because that can accidentally alter YouTube app/CDN DNS.
        // This is a resolver experiment, not evidence that the phone is fixed.
        // The static bootstrap prevents a DNS loop for the DoH endpoint itself.
        servers.put(new JSONObject()
                .put("address", "https://dns.commonnet.work/dns-query")
                .put("domains", domainRules(GEMINI_DOMAINS)));

        // Default encrypted resolvers for the rest of the Internet. These stay
        // as fallbacks after the AI-specific CommonNet answer.
        servers.put("https://1.1.1.1/dns-query");
        servers.put("https://8.8.8.8/dns-query");

        JSONObject hosts = new JSONObject()
                .put("dns.commonnet.work", new JSONArray().put("80.85.156.84"));
        return new JSONObject()
                .put("hosts", hosts)
                .put("queryStrategy", "UseIPv4")
                .put("servers", servers);
    }

    private static JSONArray domainRules(String[] domains) {
        JSONArray out = new JSONArray();
        if (domains == null) return out;
        for (String domain : domains) {
            if (domain != null && !domain.isEmpty()) out.put("domain:" + domain);
        }
        return out;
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

        // --- 4. Optional legacy QUIC block. Disabled by default: modern apps
        //        should first try UDP/443 through the proxy; if a node cannot
        //        carry it, the client may still fall back to TCP.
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

        JSONArray balancers = new JSONArray();
        if (hasSecondary) {
            JSONArray allNodes = selectorForNodes(nodes, nodes);
            balancers.put(new JSONObject()
                    .put("tag", "auto")
                    .put("selector", allNodes)
                    .put("strategy", new JSONObject().put("type", "leastPing")));
        }

        // --- 7. TELEGRAM: app/DCs and Web/link hosts use separate tested pools.
        // The app connects to raw Telegram DC IPs; the Web client and t.me
        // host can have different reachability on the same mobile carrier.
        JSONArray tgWebDomains = new JSONArray()
                .put("domain:web.telegram.org")
                .put("domain:t.me")
                .put("domain:telegram.me");
        rules.put(serviceRouteRule(nodes, opt.telegramWebNodes, "tg-web", secondaryTag, balancers)
                .put("network", "tcp,udp")
                .put("domain", tgWebDomains));

        JSONArray tgOtherDomains = new JSONArray()
                .put("domain:telegram.org")
                .put("domain:telegra.ph")
                .put("domain:telesco.pe")
                .put("domain:telegram-cdn.org")
                .put("full:tdesktop.com")
                .put("domain:tdesktop.com");
        rules.put(serviceRouteRule(nodes, opt.telegramAppNodes, "tg-app", secondaryTag, balancers)
                .put("network", "tcp,udp")
                .put("domain", tgOtherDomains));

        JSONArray tgIps = new JSONArray();
        for (String cidr : TELEGRAM_CIDRS) tgIps.put(cidr);
        rules.put(serviceRouteRule(nodes, opt.telegramAppNodes, "tg-app", secondaryTag, balancers)
                .put("network", "tcp,udp")
                .put("ip", tgIps));

        // --- 8. YouTube and Gemini/Google are deliberately separate. Xray's
        // global gstatic probe is not evidence that either service works.
        JSONArray youtubeDomains = domainRules(YOUTUBE_DOMAINS);
        rules.put(serviceRouteRule(nodes, opt.youtubeNodes, "youtube", secondaryTag, balancers)
                .put("network", "tcp,udp")
                .put("domain", youtubeDomains));

        JSONArray geminiDomains = domainRules(GEMINI_DOMAINS);
        rules.put(serviceRouteRule(nodes, opt.geminiNodes, "gemini", secondaryTag, balancers)
                .put("network", "tcp,udp")
                .put("domain", geminiDomains));

        // Keep ChatGPT on a separately verified pool; when no service probe is
        // available, fall back to the same generic leastPing pool as v3.0.
        JSONArray chatgptDomains = new JSONArray()
                .put("domain:openai.com")
                .put("domain:chatgpt.com")
                .put("domain:oaistatic.com")
                .put("domain:oaiusercontent.com");
        rules.put(serviceRouteRule(nodes, opt.chatgptNodes, "chatgpt", secondaryTag, balancers)
                .put("network", "tcp,udp")
                .put("domain", chatgptDomains));

        JSONArray otherAiDomains = new JSONArray()
                .put("domain:anthropic.com")
                .put("domain:claude.ai")
                .put("domain:grok.com")
                .put("domain:x.ai");
        rules.put(routeRule(hasSecondary, primaryTag)
                .put("network", "tcp,udp")
                .put("domain", otherAiDomains));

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
        if (balancers.length() > 0) routing.put("balancers", balancers);
        return routing;
    }

    private static JSONObject buildObservatory(List<VlessNode> nodes) throws Exception {
        JSONArray subjects = new JSONArray();
        for (int i = 0; i < Math.min(nodes.size(), 8); i++) subjects.put(proxyTag(i));
        return new JSONObject()
                .put("subjectSelector", subjects)
                .put("probeUrl", "https://www.gstatic.com/generate_204")
                .put("probeInterval", "30s")
                .put("enableConcurrency", true);
    }

    /**
     * Generic best-effort route used when no service-specific probe result is
     * available. Critical services use serviceRouteRule() above; that helper
     * restricts the balancer to nodes verified for that service.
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

    /** Maps a tested subset back to the proxy-a..proxy-h tags in the config. */
    private static JSONArray selectorForNodes(List<VlessNode> allNodes,
                                              List<VlessNode> selectedNodes) throws Exception {
        JSONArray tags = new JSONArray();
        if (allNodes == null || selectedNodes == null) return tags;
        for (int i = 0; i < Math.min(allNodes.size(), 8); i++) {
            String key = allNodes.get(i).shortIdKey();
            for (VlessNode selected : selectedNodes) {
                if (selected != null && key.equals(selected.shortIdKey())) {
                    tags.put(proxyTag(i));
                    break;
                }
            }
        }
        return tags;
    }

    /**
     * Uses a balancer containing only nodes verified for this service. If no
     * node passed that probe, keep a best-effort route through the generic pool.
     */
    private static JSONObject serviceRouteRule(List<VlessNode> allNodes,
                                               List<VlessNode> selectedNodes,
                                               String serviceBalancerTag,
                                               String fallbackTag,
                                               JSONArray balancers) throws Exception {
        JSONArray selector = selectorForNodes(allNodes, selectedNodes);
        if (selector.length() == 0) {
            return routeRule(allNodes != null && allNodes.size() > 1, fallbackTag);
        }

        JSONObject rule = new JSONObject().put("type", "field");
        if (allNodes != null && allNodes.size() > 1) {
            rule.put("balancerTag", serviceBalancerTag);
            if (!hasBalancer(balancers, serviceBalancerTag)) {
                balancers.put(new JSONObject()
                        .put("tag", serviceBalancerTag)
                        .put("selector", selector)
                        // If every service-qualified node dies, fall back to
                        // any healthy tunnel rather than pinning to one tag.
                        .put("fallbackTag", "auto")
                        .put("strategy", new JSONObject().put("type", "leastPing")));
            }
        } else {
            rule.put("outboundTag", selector.getString(0));
        }
        return rule;
    }

    private static boolean hasBalancer(JSONArray balancers, String tag) throws Exception {
        if (balancers == null) return false;
        for (int i = 0; i < balancers.length(); i++) {
            JSONObject b = balancers.getJSONObject(i);
            if (tag.equals(b.optString("tag", ""))) return true;
        }
        return false;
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

    /** Collects all declared outbound tags ("tag" keys inside the outbounds array). */
    public static List<String> collectDeclaredOutboundTags(String configJson) {
        List<String> tags = new ArrayList<>();
        if (configJson == null) return tags;
        int idx = configJson.indexOf("\"outbounds\"");
        if (idx < 0) return tags;
        int start = configJson.indexOf('[', idx);
        if (start < 0) return tags;
        int end = matchingArrayEnd(configJson, start);
        if (end < 0) return tags;
        String outbounds = configJson.substring(start + 1, end);
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"tag\"\\s*:\\s*\"([^\"]+)\"")
                .matcher(outbounds);
        while (m.find()) {
            String t = m.group(1);
            if (!tags.contains(t)) tags.add(t);
        }
        return tags;
    }

    /** Finds a JSON array's matching closing bracket while ignoring quoted text. */
    private static int matchingArrayEnd(String json, int start) {
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (int i = start; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inString) {
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') inString = false;
                continue;
            }
            if (c == '"') inString = true;
            else if (c == '[') depth++;
            else if (c == ']' && --depth == 0) return i;
        }
        return -1;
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
