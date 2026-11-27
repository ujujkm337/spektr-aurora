package app.spektr.smartdns.dns;

import app.spektr.smartdns.model.DnsEndpoint;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import okhttp3.ConnectionPool;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;

/**
 * Dual-stack encrypted DNS transport:
 *  - HTTP/2 & HTTP/1.1 DNS-over-HTTPS (RFC 8484) via OkHttpClient + ProtectedSocketFactory
 *  - Persistent TLS 1.2/1.3 DNS-over-TLS (RFC 7858, port 853) with connection reuse
 *  - Protected Direct Domestic UDP/DoH resolver for Russian .ru/.рф resources
 */
public final class UpstreamTransport {

    private static final MediaType DNS_MESSAGE_TYPE = MediaType.get("application/dns-message");
    private static final String YANDEX_DOH_URL = "https://common.dot.dns.yandex.net/dns-query";

    public static final class TransportResponse {
        public final byte[] dnsBytes;
        public final String protocolUsed;
        public final int elapsedMs;

        public TransportResponse(byte[] dnsBytes, String protocolUsed, int elapsedMs) {
            this.dnsBytes = dnsBytes;
            this.protocolUsed = protocolUsed;
            this.elapsedMs = elapsedMs;
        }
    }

    private static final class PooledDotConnection {
        final SSLSocket sslSocket;
        final DataInputStream in;
        final DataOutputStream out;
        long lastUsedMs;

        PooledDotConnection(SSLSocket sslSocket) throws IOException {
            this.sslSocket = sslSocket;
            this.in = new DataInputStream(sslSocket.getInputStream());
            this.out = new DataOutputStream(sslSocket.getOutputStream());
            this.lastUsedMs = System.currentTimeMillis();
        }

        boolean isUsable() {
            return !sslSocket.isClosed()
                    && sslSocket.isConnected()
                    && !sslSocket.isInputShutdown()
                    && !sslSocket.isOutputShutdown()
                    && (System.currentTimeMillis() - lastUsedMs) < 45_000L;
        }

        void closeQuietly() {
            try {
                sslSocket.close();
            } catch (Exception ignored) {}
        }
    }

    private final BootstrapResolver bootstrapResolver;
    private final SocketProtector protector;
    private final OkHttpClient dohClient;
    private final SSLSocketFactory sslSocketFactory;
    private final Map<String, PooledDotConnection> dotPool = new ConcurrentHashMap<>();
    private volatile List<InetAddress> physicalDnsServers = Arrays.asList();

    public UpstreamTransport(BootstrapResolver bootstrapResolver, SocketProtector protector) {
        this.bootstrapResolver = bootstrapResolver;
        this.protector = protector != null ? protector : SocketProtector.NOOP;
        this.sslSocketFactory = (SSLSocketFactory) SSLSocketFactory.getDefault();

        this.dohClient = new OkHttpClient.Builder()
                .socketFactory(new ProtectedSocketFactory(this.protector))
                .dns(this.bootstrapResolver)
                .protocols(Arrays.asList(Protocol.HTTP_2, Protocol.HTTP_1_1))
                .connectionPool(new ConnectionPool(16, 3, TimeUnit.MINUTES))
                .connectTimeout(2400, TimeUnit.MILLISECONDS)
                .readTimeout(2800, TimeUnit.MILLISECONDS)
                .writeTimeout(2400, TimeUnit.MILLISECONDS)
                .callTimeout(3400, TimeUnit.MILLISECONDS)
                .retryOnConnectionFailure(true)
                .build();
    }

    public void setPhysicalDnsServers(List<InetAddress> servers) {
        if (servers != null) {
            this.physicalDnsServers = servers;
        }
    }

    /**
     * Executes an encrypted DNS query against an endpoint, automatically choosing DoH (HTTP/2)
     * or DoT (TLS:853) and instantaneously falling back to the alternate protocol if one fails.
     */
    public TransportResponse executeEncrypted(DnsEndpoint endpoint, byte[] rawQuery) throws IOException {
        byte[] wireQuery = DnsWireUtils.withZeroTxId(rawQuery);
        boolean preferDotFirst = "DoT".equals(endpoint.activeProtocol) && endpoint.supportsDot;

        IOException firstError = null;
        if (preferDotFirst) {
            try {
                return queryDot(endpoint.dotHost, wireQuery);
            } catch (IOException e) {
                firstError = e;
            }
            if (endpoint.supportsDoh && endpoint.dohUrl != null) {
                return queryDoh(endpoint.dohUrl, wireQuery);
            }
        } else {
            if (endpoint.supportsDoh && endpoint.dohUrl != null) {
                try {
                    return queryDoh(endpoint.dohUrl, wireQuery);
                } catch (IOException e) {
                    firstError = e;
                }
            }
            if (endpoint.supportsDot && endpoint.dotHost != null) {
                return queryDot(endpoint.dotHost, wireQuery);
            }
        }
        throw firstError != null ? firstError : new IOException("No supported transport on " + endpoint.displayHost);
    }

    public TransportResponse queryDoh(String dohUrl, byte[] wireQuery) throws IOException {
        long t0 = System.nanoTime();
        Request postReq = new Request.Builder()
                .url(dohUrl)
                .post(RequestBody.create(wireQuery, DNS_MESSAGE_TYPE))
                .header("Accept", "application/dns-message")
                .header("User-Agent", "SpektrAurora/1.0")
                .build();

        try (Response resp = dohClient.newCall(postReq).execute()) {
            if (resp.code() == 405 || resp.code() == 400) {
                // RFC 8484 GET ?dns= base64url fallback
                return queryDohGet(dohUrl, wireQuery, t0);
            }
            if (!resp.isSuccessful()) {
                throw new IOException("DoH HTTP " + resp.code() + " from " + dohUrl);
            }
            ResponseBody body = resp.body();
            if (body == null) throw new IOException("Empty DoH body");
            byte[] bytes = body.bytes();
            if (bytes.length < 12) throw new IOException("Truncated DoH body");
            int ms = Math.max(1, (int) ((System.nanoTime() - t0) / 1_000_000L));
            String protoLabel = resp.protocol() == Protocol.HTTP_2 ? "DoH/H2" : "DoH";
            return new TransportResponse(bytes, protoLabel, ms);
        }
    }

    private TransportResponse queryDohGet(String dohUrl, byte[] wireQuery, long t0) throws IOException {
        String b64 = DnsWireUtils.encodeBase64UrlNoPadding(wireQuery);
        String sep = dohUrl.contains("?") ? "&" : "?";
        Request getReq = new Request.Builder()
                .url(dohUrl + sep + "dns=" + b64)
                .get()
                .header("Accept", "application/dns-message")
                .header("User-Agent", "SpektrAurora/1.0")
                .build();
        try (Response resp = dohClient.newCall(getReq).execute()) {
            if (!resp.isSuccessful() || resp.body() == null) {
                throw new IOException("DoH GET HTTP " + resp.code());
            }
            byte[] bytes = resp.body().bytes();
            if (bytes.length < 12) throw new IOException("Short DoH GET body");
            int ms = Math.max(1, (int) ((System.nanoTime() - t0) / 1_000_000L));
            return new TransportResponse(bytes, resp.protocol() == Protocol.HTTP_2 ? "DoH/H2" : "DoH", ms);
        }
    }

    public TransportResponse queryDot(String dotHost, byte[] wireQuery) throws IOException {
        long t0 = System.nanoTime();
        // Try pooled TLS connection first for ultra-low latency
        PooledDotConnection pooled = dotPool.remove(dotHost);
        if (pooled != null) {
            if (pooled.isUsable()) {
                try {
                    byte[] ans = exchangeOverDot(pooled, wireQuery);
                    pooled.lastUsedMs = System.currentTimeMillis();
                    dotPool.put(dotHost, pooled);
                    int ms = Math.max(1, (int) ((System.nanoTime() - t0) / 1_000_000L));
                    return new TransportResponse(ans, "DoT", ms);
                } catch (IOException e) {
                    pooled.closeQuietly();
                }
            } else {
                pooled.closeQuietly();
            }
        }

        // Open fresh protected TLS 853 connection
        List<InetAddress> addrs = bootstrapResolver.lookup(dotHost);
        IOException lastErr = null;
        for (int i = 0; i < Math.min(2, addrs.size()); i++) {
            InetAddress targetIp = addrs.get(i);
            Socket rawSocket = new Socket();
            try {
                rawSocket.setTcpNoDelay(true);
                rawSocket.setSoTimeout(2600);
                protector.protect(rawSocket);
                rawSocket.connect(new InetSocketAddress(targetIp, 853), 2300);

                SSLSocket sslSocket = (SSLSocket) sslSocketFactory.createSocket(rawSocket, dotHost, 853, true);
                sslSocket.setSoTimeout(2600);
                SSLParameters params = sslSocket.getSSLParameters();
                try {
                    params.setServerNames(Arrays.asList(new SNIHostName(dotHost)));
                } catch (IllegalArgumentException ignored) {}
                sslSocket.setSSLParameters(params);
                sslSocket.startHandshake();

                SSLSession session = sslSocket.getSession();
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(dotHost, session)) {
                    sslSocket.close();
                    throw new IOException("DoT TLS hostname mismatch for " + dotHost);
                }

                PooledDotConnection conn = new PooledDotConnection(sslSocket);
                byte[] ans = exchangeOverDot(conn, wireQuery);
                conn.lastUsedMs = System.currentTimeMillis();
                PooledDotConnection prev = dotPool.put(dotHost, conn);
                if (prev != null) prev.closeQuietly();

                int ms = Math.max(1, (int) ((System.nanoTime() - t0) / 1_000_000L));
                return new TransportResponse(ans, "DoT", ms);
            } catch (IOException e) {
                lastErr = e;
                try {
                    rawSocket.close();
                } catch (Exception ignored) {}
            }
        }
        throw lastErr != null ? lastErr : new IOException("DoT connect failed: " + dotHost);
    }

    private byte[] exchangeOverDot(PooledDotConnection conn, byte[] query) throws IOException {
        synchronized (conn) {
            conn.out.writeShort(query.length);
            conn.out.write(query);
            conn.out.flush();
            int respLen = conn.in.readUnsignedShort();
            if (respLen < 12 || respLen > 65535) {
                throw new IOException("Invalid DoT frame length: " + respLen);
            }
            byte[] resp = new byte[respLen];
            conn.in.readFully(resp);
            return resp;
        }
    }

    /**
     * Resolves Russian domestic domains directly via physical network DNS or domestic Yandex DNS
     * so Russian CDNs & banking endpoints retain local 0ms domestic routing.
     */
    public TransportResponse executeDomesticDirect(byte[] rawQuery) throws IOException {
        long t0 = System.nanoTime();
        List<InetAddress> candidates = new java.util.ArrayList<>(physicalDnsServers);
        try {
            candidates.add(InetAddress.getByAddress("77.88.8.8", new byte[]{77, 88, 8, 8}));
            candidates.add(InetAddress.getByAddress("77.88.8.1", new byte[]{77, 88, 8, 1}));
        } catch (Exception ignored) {}

        for (InetAddress dnsIp : candidates) {
            // Skip our own virtual TUN DNS IP if Android ever reported it
            byte[] raw = dnsIp.getAddress();
            if (raw.length == 4 && (raw[0] & 0xFF) == 10 && (raw[1] & 0xFF) == 215) {
                continue;
            }
            try (DatagramSocket ds = new DatagramSocket()) {
                protector.protect(ds);
                ds.setSoTimeout(900);
                ds.send(new DatagramPacket(rawQuery, rawQuery.length, new InetSocketAddress(dnsIp, 53)));
                byte[] buf = new byte[1500];
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                ds.receive(pkt);
                byte[] ans = Arrays.copyOf(buf, pkt.getLength());
                if (ans.length >= 12) {
                    int ms = Math.max(1, (int) ((System.nanoTime() - t0) / 1_000_000L));
                    return new TransportResponse(ans, "ПРЯМОЙ", ms);
                }
            } catch (Exception ignored) {}
        }

        // Encrypted domestic fallback over Yandex DoH
        return queryDoh(YANDEX_DOH_URL, DnsWireUtils.withZeroTxId(rawQuery));
    }

    public void shutdown() {
        for (PooledDotConnection conn : dotPool.values()) {
            conn.closeQuietly();
        }
        dotPool.clear();
        dohClient.connectionPool().evictAll();
        dohClient.dispatcher().executorService().shutdown();
    }
}
