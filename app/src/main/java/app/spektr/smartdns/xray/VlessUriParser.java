package app.spektr.smartdns.xray;

import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;
import java.net.URLDecoder;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Parses vless://, trojan:// and ss:// URIs into {@link VlessNode}s and
 * sanitizes SNI values against Russian TSPU bait lists.
 *
 * Bait SNIs (e.g. *rkn*, *.ir, *.ru exit IPs with blacklisted names) are
 * reachable outside Russia but are dropped by TSPU inside RF, so they are
 * rejected here. Russian SNI whitelist masking on foreign IPs (e.g.
 * tgnl.blog-forme.ru on an NL exit) is explicitly ALLOWED — that is the
 * whole point of the RF mobile-whitelist feeds.
 */
public final class VlessUriParser {

    private VlessUriParser() {}

    static final boolean DEBUG = System.getenv("SPEKTR_DEBUG_PARSER") != null;

    private static final String[] BAIT_SUBSTRINGS = {
            "rkn", "roskomnadzor", "fuck", "blocked", "zapret",
            "censorship", "bypass", "anti", "obhod", "zablokirovan"
    };

    private static final String[] BAIT_SUFFIXES = {
            ".ir", ".sy", ".kp", ".cn", ".vn", ".mm", ".by", ".kz", ".uz"
    };

    /** Returns true if this SNI is safe to use from inside Russia. */
    public static boolean isSniSafe(String sni) {
        if (sni == null) return true;
        String s = sni.trim().toLowerCase(Locale.ROOT);
        if (s.isEmpty()) return true;
        for (String bait : BAIT_SUBSTRINGS) {
            if (s.contains(bait)) return false;
        }
        for (String suffix : BAIT_SUFFIXES) {
            if (s.endsWith(suffix)) return false;
        }
        // Pure-IP SNI is meaningless for REALITY/TLS — treat as unsafe.
        if (s.matches("\\d{1,3}(\\.\\d{1,3}){3}")) return false;
        return true;
    }

    /** Parses one URI line. Returns null if the line is not a usable node. */
    public static VlessNode parse(String line, String source) {
        if (line == null) return null;
        String uri = line.trim();
        if (uri.isEmpty()) return null;
        // Feeds sometimes wrap lines in quotes or trailing commas.
        if (uri.startsWith("\"") && uri.endsWith("\"") && uri.length() > 2) {
            uri = uri.substring(1, uri.length() - 1).trim();
        }
        if (uri.endsWith(",")) uri = uri.substring(0, uri.length() - 1).trim();

        String lower = uri.toLowerCase(Locale.ROOT);
        if (lower.startsWith("vless://")) return parseVless(uri, source);
        if (lower.startsWith("trojan://")) return parseTrojan(uri, source);
        if (lower.startsWith("ss://")) return parseShadowsocks(uri, source);
        if (lower.startsWith("vmess://")) return parseVmess(uri, source);
        if (lower.startsWith("hysteria2://") || lower.startsWith("hy2://")) return parseHysteria2(uri, source);
        if (lower.startsWith("tuic://")) return parseTuic(uri, source);
        if (lower.startsWith("wireguard://")) return parseWireguard(uri, source);
        return null;
    }

    private static VlessNode parseVless(String uri, String source) {
        try {
            String rest = uri.substring("vless://".length());
            String remark = "";
            int hash = rest.indexOf('#');
            if (hash >= 0) {
                remark = urlDecode(rest.substring(hash + 1));
                rest = rest.substring(0, hash);
            }
            Map<String, String> q = new HashMap<>();
            int qm = rest.indexOf('?');
            if (qm >= 0) {
                parseQuery(rest.substring(qm + 1), q);
                rest = rest.substring(0, qm);
            }
            // rest = uuid@host:port  (host may be [ipv6]:port)
            int at = rest.lastIndexOf('@');
            if (at < 0) return null;
            String uuid = urlDecode(rest.substring(0, at));
            String hostPort = rest.substring(at + 1);
            HostPort hp = splitHostPort(hostPort);
            if (hp == null || hp.host.isEmpty()) return null;

            String network = firstNonEmpty(q.get("type"), q.get("network"), "tcp");
            network = normalizeNetwork(network);
            String security = firstNonEmpty(q.get("security"), "none");
            String sni = firstNonEmpty(q.get("sni"), q.get("servername"), q.get("host"), "");
            if (!isSniSafe(sni)) return null;
            // REALITY without pbk is unusable.
            if ("reality".equalsIgnoreCase(security) && isEmpty(q.get("pbk"))) return null;

            String flow = q.getOrDefault("flow", "");
            String path = firstNonEmpty(q.get("path"), "/");
            String hostHeader = q.getOrDefault("host", "");
            String serviceName = q.getOrDefault("serviceName", "");
            String alpn = q.getOrDefault("alpn", "");
            String fp = firstNonEmpty(q.get("fp"), "chrome");
            String spiderX = q.getOrDefault("spx", "/");

            return new VlessNode("vless", uuid, hp.host, hp.port, network, security,
                    sni, fp, q.getOrDefault("pbk", ""), q.getOrDefault("sid", ""),
                    spiderX, flow, path, hostHeader, serviceName, alpn,
                    remark, uri, source, guessCountry(remark));
        } catch (Exception e) {
            if (DEBUG) e.printStackTrace();
            return null;
        }
    }

    private static VlessNode parseTrojan(String uri, String source) {
        try {
            String rest = uri.substring("trojan://".length());
            String remark = "";
            int hash = rest.indexOf('#');
            if (hash >= 0) {
                remark = urlDecode(rest.substring(hash + 1));
                rest = rest.substring(0, hash);
            }
            Map<String, String> q = new HashMap<>();
            int qm = rest.indexOf('?');
            if (qm >= 0) {
                parseQuery(rest.substring(qm + 1), q);
                rest = rest.substring(0, qm);
            }
            int at = rest.lastIndexOf('@');
            if (at < 0) return null;
            String password = urlDecode(rest.substring(0, at));
            HostPort hp = splitHostPort(rest.substring(at + 1));
            if (hp == null || hp.host.isEmpty()) return null;

            String network = normalizeNetwork(firstNonEmpty(q.get("type"), "tcp"));
            String sni = firstNonEmpty(q.get("sni"), q.get("host"), "");
            if (!isSniSafe(sni)) return null;

            return new VlessNode("trojan", password, hp.host, hp.port, network, "tls",
                    sni, firstNonEmpty(q.get("fp"), "chrome"), "", "", "/",
                    "", firstNonEmpty(q.get("path"), "/"), q.getOrDefault("host", ""),
                    q.getOrDefault("serviceName", ""), q.getOrDefault("alpn", ""),
                    remark, uri, source, guessCountry(remark));
        } catch (Exception e) {
            if (DEBUG) e.printStackTrace();
            return null;
        }
    }

    private static VlessNode parseShadowsocks(String uri, String source) {
        try {
            String rest = uri.substring("ss://".length());
            String remark = "";
            int hash = rest.indexOf('#');
            if (hash >= 0) {
                remark = urlDecode(rest.substring(hash + 1));
                rest = rest.substring(0, hash);
            }
            int qm = rest.indexOf('?');
            if (qm >= 0) rest = rest.substring(0, qm);
            rest = rest.trim();
            if (rest.isEmpty()) return null;

            // Two SIP002 / legacy forms:
            //   ss://BASE64(method:password)@host:port
            //   ss://BASE64(method:password@host:port)
            String userinfoRaw;
            String hostPortRaw;
            int at = rest.lastIndexOf('@');
            if (at >= 0) {
                userinfoRaw = rest.substring(0, at);
                hostPortRaw = rest.substring(at + 1);
            } else {
                String decoded = new String(base64Decode(rest), "UTF-8");
                int at2 = decoded.lastIndexOf('@');
                if (at2 < 0) return null;
                userinfoRaw = decoded.substring(0, at2);
                hostPortRaw = decoded.substring(at2 + 1);
            }

            // Userinfo may itself be base64-encoded (very common).
            String userinfo = urlDecode(userinfoRaw);
            if (userinfo.indexOf(':') < 0) {
                String dec = new String(base64Decode(userinfoRaw), "UTF-8");
                if (dec.indexOf(':') > 0) userinfo = dec;
            }
            int colon = userinfo.indexOf(':');
            if (colon <= 0) return null;
            String method = userinfo.substring(0, colon);
            String password = userinfo.substring(colon + 1);

            HostPort hp = splitHostPort(hostPortRaw);
            if (hp == null || hp.host.isEmpty()) return null;

            // Encode as method:password so XrayConfigBuilder can split it back.
            return new VlessNode("shadowsocks", method + ":" + password, hp.host, hp.port,
                    "tcp", "none", "", "chrome", "", "", "/", "", "/", "", "", "",
                    remark, uri, source, guessCountry(remark));
        } catch (Exception e) {
            if (DEBUG) e.printStackTrace();
            return null;
        }
    }

    // ------------------------------------------------------------------
    // Extra protocols — this is what makes the app "universal"
    // ------------------------------------------------------------------

    /** vmess://BASE64(json) */
    private static VlessNode parseVmess(String uri, String source) {
        try {
            String body = uri.substring("vmess://".length()).trim();
            int hash = body.indexOf('#');
            String remark = "";
            if (hash >= 0) {
                remark = urlDecode(body.substring(hash + 1));
                body = body.substring(0, hash);
            }
            String json = new String(base64Decode(body), "UTF-8");
            java.util.Map<String, String> o = flatJson(json);
            if (o == null) return null;
            String host = o.getOrDefault("add", "");
            if (host.isEmpty()) return null;
            int port = 443;
            try { port = Integer.parseInt(opt(o, "port", "443").trim()); } catch (Exception ignored) {}
            String id = opt(o, "id", "");
            if (id.isEmpty()) return null;

            String net = normalizeNetwork(opt(o, "net", "tcp"));
            String tls = opt(o, "tls", "");
            String security = tls.isEmpty() ? "none" : "tls";
            String sni = opt(o, "sni", opt(o, "host", ""));
            if (!isSniSafe(sni)) return null;

            VlessNode n = new VlessNode("vmess", id, host, port, net, security, sni,
                    "chrome", "", "", "/", "",
                    opt(o, "path", "/"), opt(o, "host", ""),
                    opt(o, "path", ""), "",
                    remark.isEmpty() ? opt(o, "ps", "") : remark,
                    uri, source, guessCountry(remark));
            n.extraJson = json;
            return n;
        } catch (Throwable t) {
            if (DEBUG) t.printStackTrace();
            return null;
        }
    }

    /** hysteria2://password@host:port?sni=..&obfs=salamander&obfs-password=.. */
    private static VlessNode parseHysteria2(String uri, String source) {
        try {
            String rest = uri.substring(uri.indexOf("://") + 3);
            String remark = "";
            int hash = rest.indexOf('#');
            if (hash >= 0) {
                remark = urlDecode(rest.substring(hash + 1));
                rest = rest.substring(0, hash);
            }
            Map<String, String> q = new HashMap<>();
            int qm = rest.indexOf('?');
            if (qm >= 0) {
                parseQuery(rest.substring(qm + 1), q);
                rest = rest.substring(0, qm);
            }
            int at = rest.lastIndexOf('@');
            if (at < 0) return null;
            String password = urlDecode(rest.substring(0, at));
            HostPort hp = splitHostPort(rest.substring(at + 1));
            if (hp == null) return null;

            String sni = firstNonEmpty(q.get("sni"), q.get("peer"), "");
            if (!isSniSafe(sni)) return null;

            VlessNode n = new VlessNode("hysteria2", password, hp.host, hp.port,
                    "tcp", "tls", sni, "chrome", "", "", "/", "",
                    "/", "", "", q.getOrDefault("alpn", ""),
                    remark, uri, source, guessCountry(remark));
            n.obfsType = firstNonEmpty(q.get("obfs"), "");
            n.obfsPassword = firstNonEmpty(q.get("obfs-password"), q.get("obfs_password"), "");
            return n;
        } catch (Throwable t) {
            if (DEBUG) t.printStackTrace();
            return null;
        }
    }

    /** tuic://uuid:password@host:port?congestion_control=bbr&alpn=h3&sni=.. */
    private static VlessNode parseTuic(String uri, String source) {
        try {
            String rest = uri.substring("tuic://".length());
            String remark = "";
            int hash = rest.indexOf('#');
            if (hash >= 0) {
                remark = urlDecode(rest.substring(hash + 1));
                rest = rest.substring(0, hash);
            }
            Map<String, String> q = new HashMap<>();
            int qm = rest.indexOf('?');
            if (qm >= 0) {
                parseQuery(rest.substring(qm + 1), q);
                rest = rest.substring(0, qm);
            }
            int at = rest.lastIndexOf('@');
            if (at < 0) return null;
            String userinfo = urlDecode(rest.substring(0, at));
            HostPort hp = splitHostPort(rest.substring(at + 1));
            if (hp == null) return null;
            String sni = firstNonEmpty(q.get("sni"), "");
            if (!isSniSafe(sni)) return null;

            VlessNode n = new VlessNode("tuic", userinfo, hp.host, hp.port,
                    "tcp", "tls", sni, "chrome", "", "", "/", "",
                    "/", "", "", q.getOrDefault("alpn", "h3"),
                    remark, uri, source, guessCountry(remark));
            n.congestionControl = firstNonEmpty(q.get("congestion_control"), "bbr");
            return n;
        } catch (Throwable t) {
            if (DEBUG) t.printStackTrace();
            return null;
        }
    }

    /** wireguard://privatekey@host:port?publickey=..&address=..&reserved=.. */
    private static VlessNode parseWireguard(String uri, String source) {
        try {
            String rest = uri.substring("wireguard://".length());
            String remark = "";
            int hash = rest.indexOf('#');
            if (hash >= 0) {
                remark = urlDecode(rest.substring(hash + 1));
                rest = rest.substring(0, hash);
            }
            Map<String, String> q = new HashMap<>();
            int qm = rest.indexOf('?');
            if (qm >= 0) {
                parseQuery(rest.substring(qm + 1), q);
                rest = rest.substring(0, qm);
            }
            int at = rest.lastIndexOf('@');
            if (at < 0) return null;
            String priv = urlDecode(rest.substring(0, at));
            HostPort hp = splitHostPort(rest.substring(at + 1));
            if (hp == null) return null;
            String pub = firstNonEmpty(q.get("publickey"), q.get("public_key"), "");
            if (pub.isEmpty()) return null;

            VlessNode n = new VlessNode("wireguard", priv, hp.host, hp.port,
                    "tcp", "none", "", "chrome", "", "", "/", "",
                    "/", "", "", "",
                    remark, uri, source, guessCountry(remark));
            n.wgPrivateKey = priv;
            n.wgPublicKey = pub;
            n.wgPresharedKey = firstNonEmpty(q.get("presharedkey"), q.get("preshared_key"), "");
            n.wgLocalAddress = firstNonEmpty(q.get("address"), q.get("ip"), "10.0.0.2/32");
            n.wgReserved = firstNonEmpty(q.get("reserved"), "");
            return n;
        } catch (Throwable t) {
            if (DEBUG) t.printStackTrace();
            return null;
        }
    }

    private static String opt(java.util.Map<String, String> m, String k, String def) {
        String v = m.get(k);
        return v == null || v.isEmpty() ? def : v;
    }

    /**
     * Minimal flat-JSON reader for vmess:// payloads (all values are strings or
     * numbers). Kept dependency-free so the same code runs on Android and JVM.
     */
    static java.util.Map<String, String> flatJson(String json) {
        if (json == null) return null;
        java.util.Map<String, String> out = new java.util.HashMap<String, String>();
        // Hand-rolled scanner: avoids regex escaping and works identically on
        // Android's org.json-free code path.
        int i = 0;
        int n = json.length();
        int found = 0;
        while (i < n) {
            int kStart = json.indexOf('"', i);
            if (kStart < 0) break;
            int kEnd = json.indexOf('"', kStart + 1);
            if (kEnd < 0) break;
            String key = json.substring(kStart + 1, kEnd);
            int colon = json.indexOf(':', kEnd + 1);
            if (colon < 0) break;
            int v = colon + 1;
            while (v < n && Character.isWhitespace(json.charAt(v))) v++;
            if (v >= n) break;
            String val = null;
            if (json.charAt(v) == '"') {
                StringBuilder sb = new StringBuilder();
                int j = v + 1;
                while (j < n) {
                    char c = json.charAt(j);
                    if (c == '\\') {
                        if (j + 1 < n) {
                            char esc = json.charAt(j + 1);
                            if (esc == '/') { sb.append('/'); }
                            else if (esc == 'n') { sb.append('\n'); }
                            else if (esc == 't') { sb.append('\t'); }
                            else if (esc == '"') { sb.append('"'); }
                            else if (esc == '\\') { sb.append('\\'); }
                            else { sb.append(esc); }
                            j += 2;
                            continue;
                        }
                    }
                    if (c == '"') break;
                    sb.append(c);
                    j++;
                }
                val = sb.toString();
                i = j + 1;
            } else {
                int j = v;
                while (j < n && ",}\n\r\t ".indexOf(json.charAt(j)) < 0) j++;
                val = json.substring(v, j).trim();
                i = j;
            }
            if (!key.isEmpty() && val != null) {
                out.put(key, val);
                found++;
            }
        }
        return found == 0 ? null : out;
    }

    private static final class HostPort {
        final String host;
        final int port;
        HostPort(String host, int port) { this.host = host; this.port = port; }
    }

    private static HostPort splitHostPort(String hostPort) {
        if (hostPort == null || hostPort.isEmpty()) return null;
        // Many published URIs carry a trailing slash before the query
        // ("@10.0.0.1:8443/?type=tcp"). Leaving it in produces
        // "dial tcp: address 1.2.3.4:8443/:443: too many colons in address".
        int slash = hostPort.indexOf('/');
        if (slash >= 0) hostPort = hostPort.substring(0, slash);
        hostPort = hostPort.trim();
        if (hostPort.isEmpty()) return null;
        String host;
        int port = 443;
        if (hostPort.startsWith("[")) {
            int close = hostPort.indexOf(']');
            if (close < 0) return null;
            host = hostPort.substring(1, close);
            if (close + 1 < hostPort.length() && hostPort.charAt(close + 1) == ':') {
                port = parsePort(hostPort.substring(close + 2));
            }
        } else {
            int colon = hostPort.lastIndexOf(':');
            if (colon > 0) {
                String portPart = hostPort.substring(colon + 1);
                // Only treat as port if it is purely numeric.
                if (portPart.matches("\\d+")) {
                    host = hostPort.substring(0, colon);
                    port = parsePort(portPart);
                } else {
                    host = hostPort;
                }
            } else {
                host = hostPort;
            }
        }
        if (port <= 0 || port > 65535) return null;
        return new HostPort(host, port);
    }

    private static int parsePort(String s) {
        try {
            int p = Integer.parseInt(s.trim());
            return (p > 0 && p <= 65535) ? p : -1;
        } catch (Exception e) {
            return -1;
        }
    }

    private static void parseQuery(String query, Map<String, String> out) {
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            if (eq < 0) {
                out.put(urlDecode(pair), "");
            } else {
                out.put(urlDecode(pair.substring(0, eq)), urlDecode(pair.substring(eq + 1)));
            }
        }
    }

    private static String normalizeNetwork(String n) {
        if (n == null) return "tcp";
        String v = n.trim().toLowerCase(Locale.ROOT);
        if (v.equals("raw") || v.equals("tcp")) return "tcp";
        if (v.equals("splithttp")) return "xhttp";
        if (v.equals("httpupgrade")) return "httpupgrade";
        if (v.equals("ws") || v.equals("grpc") || v.equals("xhttp")) return v;
        return "tcp";
    }

    private static String firstNonEmpty(String... values) {
        if (values == null || values.length == 0) return "";
        for (int i = 0; i < values.length - 1; i++) {
            String v = values[i];
            if (v != null && !v.trim().isEmpty()) return v.trim();
        }
        // Last argument is the default.
        String def = values[values.length - 1];
        return def != null ? def : "";
    }

    private static boolean isEmpty(String s) {
        return s == null || s.trim().isEmpty();
    }

    /**
     * Percent-decoding that PRESERVES '+' .
     *
     * URLDecoder.decode() implements application/x-www-form-urlencoded, where
     * '+' means a space. In a proxy URI '+' is a literal base64 character:
     * WireGuard keys and REALITY public keys contain it. Using URLDecoder
     * silently corrupted them ("illegal base64 data at input byte 14"), and
     * also mangled %2B values. So we decode '%XX' ourselves and leave '+' alone.
     */
    private static String urlDecode(String s) {
        if (s == null) return "";
        if (s.indexOf('%') < 0) return s;
        StringBuilder sb = new StringBuilder(s.length());
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()) {
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    bytes.write((hi << 4) + lo);
                    i += 3;
                    continue;
                }
            }
            // flush pending UTF-8 bytes before appending a raw char
            if (bytes.size() > 0) {
                sb.append(new String(bytes.toByteArray(), StandardCharsets.UTF_8));
                bytes.reset();
            }
            sb.append(c);
            i++;
        }
        if (bytes.size() > 0) {
            sb.append(new String(bytes.toByteArray(), StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    private static byte[] base64Decode(String s) {
        String t = s.replace('-', '+').replace('_', '/');
        while (t.length() % 4 != 0) t += "=";
        try {
            // JVM self-test path (java.util.Base64, Java 8+)
            return java.util.Base64.getDecoder().decode(t);
        } catch (Throwable ignored) {
            // Android path (API 24 has no java.util.Base64) via reflection so the
            // same class also compiles/runs on a plain JVM.
            try {
                Class<?> b64 = Class.forName("android.util.Base64");
                java.lang.reflect.Method m = b64.getMethod("decode", String.class, int.class);
                Object res = m.invoke(null, t, 0);
                return (byte[]) res;
            } catch (Throwable t2) {
                return new byte[0];
            }
        }
    }

    /** Best-effort ISO country from remark flags / [XX] / "XX " prefixes. */
    static String guessCountry(String remark) {
        if (remark == null || remark.isEmpty()) return "";
        String r = remark.trim();
        // Regional indicator flags: 🇯🇵 etc. (surrogate pairs)
        if (r.length() >= 4) {
            int cp1 = r.codePointAt(0);
            int cp2 = r.codePointAt(Character.charCount(cp1));
            if (isRegionalIndicator(cp1) && isRegionalIndicator(cp2)) {
                char c1 = (char) (cp1 - 0x1F1E6 + 'A');
                char c2 = (char) (cp2 - 0x1F1E6 + 'A');
                return "" + c1 + c2;
            }
        }
        // [JP] / (JP) / JP- / JP_
        String up = r.toUpperCase(Locale.ROOT);
        if (up.startsWith("[") && up.length() > 3) {
            int close = up.indexOf(']');
            if (close == 3) return up.substring(1, 3);
        }
        if (up.length() >= 3 && Character.isLetter(up.charAt(0)) && Character.isLetter(up.charAt(1))) {
            char c2 = up.charAt(2);
            if (c2 == ' ' || c2 == '-' || c2 == '_' || c2 == '[' || c2 == '(') {
                return up.substring(0, 2);
            }
        }
        return "";
    }

    private static boolean isRegionalIndicator(int cp) {
        return cp >= 0x1F1E6 && cp <= 0x1F1FF;
    }
}
