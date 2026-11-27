package app.spektr.smartdns.xray;

import java.util.Locale;

/**
 * Single parsed proxy node (VLESS / Trojan / Shadowsocks) ready to be turned
 * into an Xray outbound by {@link XrayConfigBuilder}.
 */
public final class VlessNode {

    public final String protocol;      // vless | trojan | shadowsocks | wireguard | hysteria2 | tuic
    public final String uuidOrPassword;
    public final String address;       // host or IP (may be a domain for xhttp/ws)
    public final int port;
    public final String network;       // tcp | ws | grpc | xhttp | httpupgrade | splithttp
    public final String security;      // reality | tls | none
    public final String sni;           // serverName (REALITY/TLS)
    public final String fingerprint;   // fp
    public final String publicKey;     // pbk (REALITY)
    public final String shortId;       // sid (REALITY)
    public final String spiderX;       // spx (REALITY)
    public final String flow;          // xtls-rprx-vision | ""
    public final String path;          // ws/xhttp path
    public final String hostHeader;    // ws Host header
    public final String serviceName;   // grpc serviceName
    public final String alpn;          // comma-separated
    public final String remark;        // #fragment, URL-decoded
    public final String rawUri;
    public final String source;        // feed name / "seed" / "custom"
    public final String countryCode;   // best-effort from remark, may be ""
    // --- protocol-specific extras (empty unless relevant) ---
    public String wgPrivateKey = "";
    public String wgPublicKey = "";
    public String wgPresharedKey = "";
    public String wgLocalAddress = "10.0.0.2/32";
    public String wgReserved = "";
    public String obfsType = "";
    public String obfsPassword = "";
    public String congestionControl = "";
    public String extraJson = "";      // raw JSON body of vmess:// links
    public volatile long measuredMs = -1; // filled by VlessKeyHarvester
    public volatile boolean measuredOk = false;

    public VlessNode(String protocol, String uuidOrPassword, String address, int port,
                     String network, String security, String sni, String fingerprint,
                     String publicKey, String shortId, String spiderX, String flow,
                     String path, String hostHeader, String serviceName, String alpn,
                     String remark, String rawUri, String source, String countryCode) {
        this.protocol = protocol;
        this.uuidOrPassword = uuidOrPassword;
        this.address = address;
        this.port = port;
        this.network = network;
        this.security = security;
        this.sni = sni;
        this.fingerprint = fingerprint;
        this.publicKey = publicKey;
        this.shortId = shortId;
        this.spiderX = spiderX;
        this.flow = flow;
        this.path = path;
        this.hostHeader = hostHeader;
        this.serviceName = serviceName;
        this.alpn = alpn;
        this.remark = remark;
        this.rawUri = rawUri;
        this.source = source;
        this.countryCode = countryCode;
    }

    public String displayName() {
        String r = remark != null ? remark.trim() : "";
        if (!r.isEmpty()) return r;
        String cc = countryCode != null && !countryCode.isEmpty() ? "[" + countryCode + "] " : "";
        return cc + address + ":" + port;
    }

    public String shortIdKey() {
        return protocol + "|" + address.toLowerCase(Locale.ROOT) + "|" + port + "|" + uuidOrPassword;
    }

    public boolean isReality() {
        return "reality".equalsIgnoreCase(security);
    }

    public boolean isVision() {
        return flow != null && flow.contains("vision");
    }

    /**
     * True when AndroidLibXrayLite's Xray-core can actually build an outbound
     * for this node. Hysteria2/TUIC are sing-box protocols that Xray-core does
     * NOT implement ("unknown config id: hysteria2") — feeding one of those to
     * the core fails the WHOLE config, so such keys must be filtered out at
     * harvest time instead of breaking the tunnel.
     */
    public boolean isSupportedByXray() {
        if (protocol == null) return false;
        switch (protocol) {
            case "vless":
            case "vmess":
            case "trojan":
            case "shadowsocks":
            case "wireguard":
                return true;
            default:
                return false;
        }
    }

    /** Reason a node was rejected, for diagnostics. */
    public String unsupportedReason() {
        if (isSupportedByXray()) return "";
        return "Xray-core не поддерживает протокол " + protocol + " (это формат sing-box)";
    }
}
