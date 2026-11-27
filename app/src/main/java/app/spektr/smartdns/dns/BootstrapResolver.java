package app.spektr.smartdns.dns;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import okhttp3.Dns;

/**
 * Loop-free Bootstrap DNS resolver for upstream DoH and DoT server hostnames.
 * Never invokes Android's system DNS, preventing recursive VPN loops.
 */
public final class BootstrapResolver implements Dns {

    private static final String[] BOOTSTRAP_SERVERS = new String[]{
            "8.8.8.8",
            "1.1.1.1",
            "9.9.9.9",
            "77.88.8.8"
    };

    private static final class CachedAddrs {
        final List<InetAddress> addresses;
        final long expiresAtMs;

        CachedAddrs(List<InetAddress> addresses, long expiresAtMs) {
            this.addresses = addresses;
            this.expiresAtMs = expiresAtMs;
        }
    }

    private final DnsServerCatalog catalog;
    private final SocketProtector protector;
    private final Map<String, CachedAddrs> cache = new ConcurrentHashMap<>();

    public BootstrapResolver(DnsServerCatalog catalog, SocketProtector protector) {
        this.catalog = catalog;
        this.protector = protector != null ? protector : SocketProtector.NOOP;
    }

    @Override
    public List<InetAddress> lookup(String hostname) throws UnknownHostException {
        if (hostname == null || hostname.trim().isEmpty()) {
            throw new UnknownHostException("Empty hostname");
        }
        String host = hostname.trim().toLowerCase(Locale.ROOT);

        // 1. Direct numeric IPv4 literal check
        byte[] literalIp = parseIpv4Literal(host);
        if (literalIp != null) {
            return Collections.singletonList(InetAddress.getByAddress(host, literalIp));
        }

        // 2. Check fresh bootstrap cache
        CachedAddrs cached = cache.get(host);
        long now = System.currentTimeMillis();
        if (cached != null && now < cached.expiresAtMs && !cached.addresses.isEmpty()) {
            return cached.addresses;
        }

        List<InetAddress> resolved = new ArrayList<>(4);

        // 3. Query raw protected UDP bootstrap servers for fresh IPs
        byte[] query = DnsWireUtils.buildQuery(host, DnsWireUtils.TYPE_A, 0x4B1D);
        for (String bsIp : BOOTSTRAP_SERVERS) {
            byte[] bsBytes = parseIpv4Literal(bsIp);
            if (bsBytes == null) continue;
            try (DatagramSocket ds = new DatagramSocket()) {
                protector.protect(ds);
                ds.setSoTimeout(1100);
                InetAddress target = InetAddress.getByAddress(bsIp, bsBytes);
                ds.send(new DatagramPacket(query, query.length, new InetSocketAddress(target, 53)));
                byte[] respBuf = new byte[1024];
                DatagramPacket respPkt = new DatagramPacket(respBuf, respBuf.length);
                ds.receive(respPkt);
                byte[] data = new byte[respPkt.getLength()];
                System.arraycopy(respBuf, 0, data, 0, data.length);
                DnsWireUtils.DnsInspectResult inspect = DnsWireUtils.inspectResponse(data);
                if (inspect.valid && inspect.rcode == 0 && !inspect.hasSinkholeIp && !inspect.ipv4Answers.isEmpty()) {
                    for (String ipStr : inspect.ipv4Answers) {
                        byte[] ipB = parseIpv4Literal(ipStr);
                        if (ipB != null) {
                            resolved.add(InetAddress.getByAddress(host, ipB));
                        }
                    }
                    if (!resolved.isEmpty()) {
                        break;
                    }
                }
            } catch (Exception ignored) {
                // Try next bootstrap server
            }
        }

        // 4. Append pre-verified catalog fallback IPs (vital if ISP blocks UDP:53!)
        if (catalog != null) {
            String[] fallbackIps = catalog.getBootstrapIps(host);
            if (fallbackIps != null) {
                for (String fb : fallbackIps) {
                    byte[] ipB = parseIpv4Literal(fb);
                    if (ipB != null) {
                        InetAddress addr = InetAddress.getByAddress(host, ipB);
                        if (!resolved.contains(addr)) {
                            resolved.add(addr);
                        }
                    }
                }
            }
        }

        if (resolved.isEmpty()) {
            throw new UnknownHostException("Bootstrap failed for " + host);
        }

        List<InetAddress> immutable = Collections.unmodifiableList(resolved);
        cache.put(host, new CachedAddrs(immutable, now + 10 * 60_000L)); // 10 min TTL
        return immutable;
    }

    public static byte[] parseIpv4Literal(String s) {
        if (s == null) return null;
        String[] parts = s.trim().split("\\.");
        if (parts.length != 4) return null;
        byte[] out = new byte[4];
        try {
            for (int i = 0; i < 4; i++) {
                if (parts[i].isEmpty()) return null;
                int v = Integer.parseInt(parts[i]);
                if (v < 0 || v > 255) return null;
                out[i] = (byte) v;
            }
            return out;
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
