package app.spektr.smartdns.dns;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Pure RFC 1035 wire-format DNS parser, builder, validator, and Smart-DNS leak shield.
 */
public final class DnsWireUtils {

    public static final int TYPE_A = 1;
    public static final int TYPE_CNAME = 5;
    public static final int TYPE_AAAA = 28;
    public static final int TYPE_SVCB = 64;
    public static final int TYPE_HTTPS = 65;

    private DnsWireUtils() {}

    public static final class ParsedQuestion {
        public final int txId;
        public final int flags;
        public final String qname;
        public final int qtype;
        public final int qclass;
        public final int questionEndOffset;

        public ParsedQuestion(int txId, int flags, String qname, int qtype, int qclass, int questionEndOffset) {
            this.txId = txId;
            this.flags = flags;
            this.qname = qname;
            this.qtype = qtype;
            this.qclass = qclass;
            this.questionEndOffset = questionEndOffset;
        }
    }

    public static final class DnsInspectResult {
        public final boolean valid;
        public final int rcode;
        public final int ancount;
        public final List<String> ipv4Answers;
        public final int minTtlSeconds;
        public final boolean hasSinkholeIp;

        public DnsInspectResult(
                boolean valid,
                int rcode,
                int ancount,
                List<String> ipv4Answers,
                int minTtlSeconds,
                boolean hasSinkholeIp
        ) {
            this.valid = valid;
            this.rcode = rcode;
            this.ancount = ancount;
            this.ipv4Answers = ipv4Answers;
            this.minTtlSeconds = minTtlSeconds;
            this.hasSinkholeIp = hasSinkholeIp;
        }
    }

    public static String qtypeToString(int qtype) {
        switch (qtype) {
            case TYPE_A: return "A";
            case TYPE_AAAA: return "AAAA";
            case TYPE_HTTPS: return "HTTPS";
            case TYPE_SVCB: return "SVCB";
            case TYPE_CNAME: return "CNAME";
            case 15: return "MX";
            case 16: return "TXT";
            case 33: return "SRV";
            default: return "TYPE" + qtype;
        }
    }

    /**
     * Parses the first Question of a DNS query packet safely.
     */
    public static ParsedQuestion parseQuestion(byte[] packet) {
        if (packet == null || packet.length < 17) {
            return null;
        }
        int txId = ((packet[0] & 0xFF) << 8) | (packet[1] & 0xFF);
        int flags = ((packet[2] & 0xFF) << 8) | (packet[3] & 0xFF);
        // Must be a query (QR bit == 0)
        if ((flags & 0x8000) != 0) {
            return null;
        }
        int qdCount = ((packet[4] & 0xFF) << 8) | (packet[5] & 0xFF);
        if (qdCount < 1) {
            return null;
        }

        StringBuilder sb = new StringBuilder(64);
        int pos = 12;
        int jumps = 0;
        int endPos = -1;

        while (pos < packet.length) {
            int len = packet[pos] & 0xFF;
            if (len == 0) {
                pos++;
                if (endPos == -1) endPos = pos;
                break;
            }
            if ((len & 0xC0) == 0xC0) {
                if (pos + 1 >= packet.length) return null;
                if (endPos == -1) endPos = pos + 2;
                int ptr = ((len & 0x3F) << 8) | (packet[pos + 1] & 0xFF);
                if (ptr < 12 || ptr >= packet.length || ++jumps > 16) return null;
                pos = ptr;
            } else if ((len & 0xC0) != 0) {
                return null;
            } else {
                pos++;
                if (pos + len > packet.length) return null;
                if (sb.length() > 0) sb.append('.');
                for (int i = 0; i < len; i++) {
                    char c = (char) (packet[pos + i] & 0xFF);
                    if (c >= 'A' && c <= 'Z') {
                        c = (char) (c + 32);
                    }
                    sb.append(c);
                }
                pos += len;
            }
        }

        if (endPos == -1 || endPos + 4 > packet.length) {
            return null;
        }
        int qtype = ((packet[endPos] & 0xFF) << 8) | (packet[endPos + 1] & 0xFF);
        int qclass = ((packet[endPos + 2] & 0xFF) << 8) | (packet[endPos + 3] & 0xFF);

        String domain = sb.toString().trim();
        while (domain.endsWith(".")) {
            domain = domain.substring(0, domain.length() - 1);
        }
        return new ParsedQuestion(txId, flags, domain, qtype, qclass, endPos + 4);
    }

    /**
     * Builds a clean standard recursive DNS query packet.
     */
    public static byte[] buildQuery(String domain, int qtype, int txId) {
        String clean = domain == null ? "" : domain.trim().toLowerCase(Locale.ROOT);
        while (clean.endsWith(".")) {
            clean = clean.substring(0, clean.length() - 1);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        // Header: ID, Flags=0x0100 (RD=1), QDCOUNT=1, AN=0, NS=0, AR=0
        out.write((txId >> 8) & 0xFF);
        out.write(txId & 0xFF);
        out.write(0x01);
        out.write(0x00);
        out.write(0x00);
        out.write(0x01);
        for (int i = 0; i < 6; i++) out.write(0x00);

        if (!clean.isEmpty()) {
            String[] labels = clean.split("\\.");
            for (String label : labels) {
                byte[] bytes = label.getBytes(StandardCharsets.UTF_8);
                if (bytes.length == 0 || bytes.length > 63) continue;
                out.write(bytes.length);
                out.write(bytes, 0, bytes.length);
            }
        }
        out.write(0x00);
        out.write((qtype >> 8) & 0xFF);
        out.write(qtype & 0xFF);
        out.write(0x00);
        out.write(0x01); // CLASS IN
        return out.toByteArray();
    }

    /**
     * Builds an instant synthetic NOERROR (NODATA, 0 answers) response for a query.
     * Used to shield Smart-DNS AI/Gaming domains from IPv6 (AAAA) & ECH/QUIC (Type 65 HTTPS) geo-leaks.
     */
    public static byte[] buildEmptyNoErrorResponse(byte[] query, ParsedQuestion pq) {
        if (query == null || pq == null || pq.questionEndOffset > query.length) {
            return null;
        }
        int qSectionLen = pq.questionEndOffset - 12;
        byte[] resp = new byte[12 + qSectionLen];
        resp[0] = query[0];
        resp[1] = query[1];
        // QR=1, Opcode=0, AA=0, TC=0, RD=1, RA=1, RCODE=0 -> 0x8180
        resp[2] = (byte) 0x81;
        resp[3] = (byte) 0x80;
        // QDCOUNT = 1
        resp[4] = 0x00;
        resp[5] = 0x01;
        // ANCOUNT, NSCOUNT, ARCOUNT = 0
        System.arraycopy(query, 12, resp, 12, qSectionLen);
        return resp;
    }

    /**
     * Builds a SERVFAIL response when all upstreams fail so client apps fail fast instead of hanging.
     */
    public static byte[] buildServFailResponse(byte[] query, ParsedQuestion pq) {
        if (query == null || pq == null || pq.questionEndOffset > query.length) {
            return null;
        }
        int qSectionLen = pq.questionEndOffset - 12;
        byte[] resp = new byte[12 + qSectionLen];
        resp[0] = query[0];
        resp[1] = query[1];
        // QR=1, RD=1, RA=1, RCODE=2 (SERVFAIL) -> 0x8182
        resp[2] = (byte) 0x81;
        resp[3] = (byte) 0x82;
        resp[4] = 0x00;
        resp[5] = 0x01;
        System.arraycopy(query, 12, resp, 12, qSectionLen);
        return resp;
    }

    private static int skipName(byte[] buf, int offset) {
        int pos = offset;
        int steps = 0;
        while (pos < buf.length) {
            int b = buf[pos] & 0xFF;
            if (b == 0) {
                return pos + 1;
            }
            if ((b & 0xC0) == 0xC0) {
                if (pos + 1 >= buf.length) return -1;
                return pos + 2;
            }
            if ((b & 0xC0) != 0) {
                return -1;
            }
            pos += 1 + b;
            if (++steps > 128) return -1;
        }
        return -1;
    }

    /**
     * Inspects a DNS response packet: validates structure, extracts RCODE, IPv4 A records, min TTL,
     * and detects sinkhole IPs (0.0.0.0, 127.x.x.x).
     */
    public static DnsInspectResult inspectResponse(byte[] resp) {
        if (resp == null || resp.length < 12) {
            return new DnsInspectResult(false, -1, 0, Collections.emptyList(), 30, false);
        }
        int flags = ((resp[2] & 0xFF) << 8) | (resp[3] & 0xFF);
        // Must have QR == 1
        if ((flags & 0x8000) == 0) {
            return new DnsInspectResult(false, -1, 0, Collections.emptyList(), 30, false);
        }
        int rcode = flags & 0x000F;
        int qdCount = ((resp[4] & 0xFF) << 8) | (resp[5] & 0xFF);
        int anCount = ((resp[6] & 0xFF) << 8) | (resp[7] & 0xFF);

        int pos = 12;
        for (int i = 0; i < qdCount; i++) {
            pos = skipName(resp, pos);
            if (pos < 0 || pos + 4 > resp.length) {
                return new DnsInspectResult(false, rcode, anCount, Collections.emptyList(), 30, false);
            }
            pos += 4;
        }

        List<String> ipv4s = new ArrayList<>(4);
        int minTtl = Integer.MAX_VALUE;
        boolean sinkhole = false;

        for (int i = 0; i < anCount; i++) {
            pos = skipName(resp, pos);
            if (pos < 0 || pos + 10 > resp.length) {
                break;
            }
            int rtype = ((resp[pos] & 0xFF) << 8) | (resp[pos + 1] & 0xFF);
            long ttl = ((long) (resp[pos + 4] & 0xFF) << 24)
                    | ((long) (resp[pos + 5] & 0xFF) << 16)
                    | ((long) (resp[pos + 6] & 0xFF) << 8)
                    | (resp[pos + 7] & 0xFF);
            int rdlen = ((resp[pos + 8] & 0xFF) << 8) | (resp[pos + 9] & 0xFF);
            pos += 10;
            if (pos + rdlen > resp.length) {
                break;
            }
            if (ttl > 0 && ttl < minTtl) {
                minTtl = (int) Math.min(ttl, 3600);
            }
            if (rtype == TYPE_A && rdlen == 4) {
                int b0 = resp[pos] & 0xFF;
                int b1 = resp[pos + 1] & 0xFF;
                int b2 = resp[pos + 2] & 0xFF;
                int b3 = resp[pos + 3] & 0xFF;
                if ((b0 == 0 && b1 == 0 && b2 == 0 && b3 == 0) || b0 == 127 || b0 == 0) {
                    sinkhole = true;
                }
                ipv4s.add(b0 + "." + b1 + "." + b2 + "." + b3);
            }
            pos += rdlen;
        }

        int clampedTtl = (minTtl == Integer.MAX_VALUE) ? 45 : Math.max(20, Math.min(300, minTtl));
        return new DnsInspectResult(true, rcode, anCount, ipv4s, clampedTtl, sinkhole);
    }

    /**
     * Checks whether an AI flagship domain resolved to a raw unproxied Google/Cloudflare/Anthropic IP
     * instead of a Smart-DNS SNI proxy IP.
     */
    public static boolean isUnproxiedFlagshipAiResponse(String domain, List<String> ipv4s) {
        if (domain == null || ipv4s == null || ipv4s.isEmpty()) {
            return false;
        }
        String d = domain.toLowerCase(Locale.ROOT);
        boolean isGoogleAi = d.equals("gemini.google.com")
                || d.equals("aistudio.google.com")
                || d.equals("notebooklm.google.com")
                || d.equals("robinfrontend-pa.googleapis.com")
                || d.equals("proactivebackend-pa.googleapis.com")
                || d.equals("generativelanguage.googleapis.com");

        boolean isCfOrAnthropicAi = d.equals("chatgpt.com")
                || d.equals("api.openai.com")
                || d.equals("android.chat.openai.com")
                || d.equals("claude.ai")
                || d.equals("grok.com");

        if (!isGoogleAi && !isCfOrAnthropicAi) {
            return false;
        }

        for (String ip : ipv4s) {
            if (isGoogleAi) {
                if (ip.startsWith("142.250.") || ip.startsWith("142.251.")
                        || ip.startsWith("172.217.") || ip.startsWith("216.58.")
                        || ip.startsWith("74.125.") || ip.startsWith("192.178.")) {
                    return true;
                }
            }
            if (isCfOrAnthropicAi) {
                if (ip.startsWith("104.18.") || ip.startsWith("104.16.")
                        || ip.startsWith("104.17.") || ip.startsWith("172.64.")
                        || ip.startsWith("172.66.") || ip.startsWith("188.114.")
                        || ip.startsWith("160.79.104.")) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Prepares a copy of a query with TxID=0x0000 for RFC 8484 DoH upstream transport.
     */
    public static byte[] withZeroTxId(byte[] query) {
        byte[] copy = Arrays.copyOf(query, query.length);
        copy[0] = 0;
        copy[1] = 0;
        return copy;
    }

    /**
     * Restores the client's 2-byte Transaction ID and ensures response fits inside single-packet UDP MTU.
     */
    public static byte[] finalizeResponseForClient(byte[] upstreamResp, int clientTxId, int maxUdpPayload) {
        if (upstreamResp == null || upstreamResp.length < 12) {
            return null;
        }
        byte[] out = Arrays.copyOf(upstreamResp, upstreamResp.length);
        out[0] = (byte) ((clientTxId >> 8) & 0xFF);
        out[1] = (byte) (clientTxId & 0xFF);
        // Clear TC (truncated) bit if payload is already present so client doesn't retry over TCP
        out[2] = (byte) (out[2] & ~0x02);

        if (out.length <= maxUdpPayload) {
            return out;
        }

        // Trim ADDITIONAL records (ARCOUNT) cleanly if response exceeds safe MTU payload
        int qd = ((out[4] & 0xFF) << 8) | (out[5] & 0xFF);
        int an = ((out[6] & 0xFF) << 8) | (out[7] & 0xFF);
        int ns = ((out[8] & 0xFF) << 8) | (out[9] & 0xFF);
        int pos = 12;
        for (int i = 0; i < qd; i++) {
            pos = skipName(out, pos);
            if (pos < 0 || pos + 4 > out.length) return out;
            pos += 4;
        }
        int answerEnd = pos;
        for (int i = 0; i < an; i++) {
            pos = skipName(out, pos);
            if (pos < 0 || pos + 10 > out.length) return out;
            int rdlen = ((out[pos + 8] & 0xFF) << 8) | (out[pos + 9] & 0xFF);
            pos += 10 + rdlen;
            if (pos > out.length) return out;
            answerEnd = pos;
        }
        int nsEnd = answerEnd;
        for (int i = 0; i < ns; i++) {
            pos = skipName(out, pos);
            if (pos < 0 || pos + 10 > out.length) break;
            int rdlen = ((out[pos + 8] & 0xFF) << 8) | (out[pos + 9] & 0xFF);
            pos += 10 + rdlen;
            if (pos > out.length) break;
            nsEnd = pos;
        }
        if (nsEnd <= maxUdpPayload) {
            byte[] trimmed = Arrays.copyOf(out, nsEnd);
            trimmed[10] = 0;
            trimmed[11] = 0; // ARCOUNT = 0
            return trimmed;
        }
        if (answerEnd <= maxUdpPayload) {
            byte[] trimmed = Arrays.copyOf(out, answerEnd);
            trimmed[8] = 0;
            trimmed[9] = 0; // NSCOUNT = 0
            trimmed[10] = 0;
            trimmed[11] = 0; // ARCOUNT = 0
            return trimmed;
        }
        return out;
    }

    /**
     * Pure RFC 4648 Base64URL encoder (without '=' padding) compatible with all Android API levels & JVM.
     */
    private static final char[] B64URL_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();

    public static String encodeBase64UrlNoPadding(byte[] data) {
        if (data == null || data.length == 0) return "";
        StringBuilder sb = new StringBuilder((data.length * 4 + 2) / 3);
        int i = 0;
        while (i + 2 < data.length) {
            int n = ((data[i] & 0xFF) << 16) | ((data[i + 1] & 0xFF) << 8) | (data[i + 2] & 0xFF);
            sb.append(B64URL_ALPHABET[(n >> 18) & 63]);
            sb.append(B64URL_ALPHABET[(n >> 12) & 63]);
            sb.append(B64URL_ALPHABET[(n >> 6) & 63]);
            sb.append(B64URL_ALPHABET[n & 63]);
            i += 3;
        }
        int rem = data.length - i;
        if (rem == 1) {
            int n = (data[i] & 0xFF) << 4;
            sb.append(B64URL_ALPHABET[(n >> 6) & 63]);
            sb.append(B64URL_ALPHABET[n & 63]);
        } else if (rem == 2) {
            int n = ((data[i] & 0xFF) << 10) | ((data[i + 1] & 0xFF) << 2);
            sb.append(B64URL_ALPHABET[(n >> 12) & 63]);
            sb.append(B64URL_ALPHABET[(n >> 6) & 63]);
            sb.append(B64URL_ALPHABET[n & 63]);
        }
        return sb.toString();
    }
}
