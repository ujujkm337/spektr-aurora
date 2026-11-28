package app.spektr.smartdns.xray;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReferenceArray;

/**
 * TCP-path checks through the live Xray SOCKS inbound. This exercises Xray DNS,
 * service-routing rules, and proxy egress, but it is not an app login/stream or
 * a raw Android-TUN/QUIC test. Those distinctions are printed in the report.
 */
public final class XrayTunnelDiagnostics {

    public static final int DEFAULT_SOCKS_PORT = 10808;
    private static final int LOCAL_CONNECT_TIMEOUT_MS = 1200;
    private static final int REMOTE_TIMEOUT_MS = 4500;
    private static final int DIAGNOSTIC_TIMEOUT_MS = 15000;
    private static final int MAX_PARALLEL = 6;

    private static final Target[] TARGETS = {
            // Telegram Android uses raw DC IPs; TCP reachability is not MTProto auth.
            new Target("Telegram app DC1 TCP/443", "149.154.175.50", 443, null, true, false),
            new Target("Telegram app DC2 TCP/443", "149.154.167.50", 443, null, true, false),
            new Target("Telegram app DC5 TCP/443", "91.108.56.130", 443, null, true, false),
            new Target("Telegram Web", "web.telegram.org", 443, "/", false, false),
            new Target("Telegram links", "t.me", 443, "/", false, false),
            // /generate_204 is a TCP fallback check; video playback itself is not downloaded.
            new Target("YouTube TCP fallback", "www.youtube.com", 443, "/generate_204", false, false),
            new Target("YouTube app API TLS", "youtubei.googleapis.com", 443, null, false, true),
            new Target("YouTube CDN TLS", "redirector.googlevideo.com", 443, null, false, true),
            new Target("Gemini web", "gemini.google.com", 443, "/", false, false),
            new Target("Gemini API TLS", "generativelanguage.googleapis.com", 443, null, false, true),
            new Target("ChatGPT control", "chatgpt.com", 443, "/", false, false),
            // These use Xray's configured RU direct DNS/routing rules.
            new Target("RU direct Yandex", "yandex.ru", 443, "/", false, false),
            new Target("RU direct Gosuslugi", "www.gosuslugi.ru", 443, "/", false, false)
    };

    private XrayTunnelDiagnostics() {}

    public static final class Result {
        public final String service;
        public final String host;
        public final boolean ok;
        public final long elapsedMs;
        public final int httpStatus;
        public final String detail;

        private Result(String service, String host, boolean ok, long elapsedMs,
                       int httpStatus, String detail) {
            this.service = service;
            this.host = host;
            this.ok = ok;
            this.elapsedMs = elapsedMs;
            this.httpStatus = httpStatus;
            this.detail = detail;
        }

        public String line() {
            StringBuilder b = new StringBuilder();
            b.append(ok ? "OK " : "FAIL ").append(service).append(" [").append(host).append(']');
            if (httpStatus > 0) b.append(" HTTP ").append(httpStatus);
            b.append(" · ").append(elapsedMs).append("ms");
            if (detail != null && !detail.isEmpty()) b.append(" · ").append(detail);
            return b.toString();
        }
    }

    /** Probes all targets concurrently; null results become explicit timeouts. */
    public static List<Result> run() {
        return run(DEFAULT_SOCKS_PORT);
    }

    public static List<Result> run(int socksPort) {
        if (!isSocksBridgeUp(socksPort)) {
            List<Result> down = new ArrayList<Result>();
            down.add(new Result("Xray SOCKS bridge", "127.0.0.1:" + socksPort,
                    false, 0L, 0, "мост не слушает или SOCKS5 handshake не прошёл"));
            return down;
        }

        int count = TARGETS.length;
        AtomicReferenceArray<Result> results = new AtomicReferenceArray<Result>(count);
        CountDownLatch latch = new CountDownLatch(count);
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(MAX_PARALLEL, count), r -> {
            Thread t = new Thread(r, "spektr-xray-diag");
            t.setDaemon(true);
            return t;
        });
        for (int i = 0; i < count; i++) {
            final int index = i;
            pool.execute(() -> {
                try {
                    results.set(index, probe(TARGETS[index], socksPort));
                } catch (Throwable t) {
                    Target target = TARGETS[index];
                    results.set(index, failure(target, 0L, errorName(t)));
                } finally {
                    latch.countDown();
                }
            });
        }

        try {
            latch.await(DIAGNOSTIC_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        pool.shutdownNow();

        List<Result> out = new ArrayList<Result>(count);
        for (int i = 0; i < count; i++) {
            Result r = results.get(i);
            if (r == null) {
                Target t = TARGETS[i];
                r = failure(t, DIAGNOSTIC_TIMEOUT_MS, "probe timeout (Xray route/DNS may be stuck)");
            }
            out.add(r);
        }
        return out;
    }

    public static boolean isSocksBridgeUp() {
        return isSocksBridgeUp(DEFAULT_SOCKS_PORT);
    }

    private static boolean isSocksBridgeUp(int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port),
                    LOCAL_CONNECT_TIMEOUT_MS);
            s.setSoTimeout(1200);
            OutputStream out = s.getOutputStream();
            InputStream in = s.getInputStream();
            out.write(new byte[]{0x05, 0x01, 0x00});
            out.flush();
            byte[] reply = readFully(in, 2);
            return reply[0] == 0x05 && reply[1] == 0x00;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static Result probe(Target target, int socksPort) {
        long start = System.currentTimeMillis();
        Socket raw = new Socket();
        try {
            raw.connect(new InetSocketAddress("127.0.0.1", socksPort), LOCAL_CONNECT_TIMEOUT_MS);
            raw.setSoTimeout(REMOTE_TIMEOUT_MS);
            raw.setTcpNoDelay(true);
            String socksError = socks5Connect(raw, target.host, target.port);
            if (socksError != null) {
                return failure(target, elapsed(start), socksError);
            }

            // A SOCKS CONNECT to the Telegram DC IP checks its CIDR route and
            // TCP reachability; Telegram MTProto, login, and app state remain untested.
            if (target.tcpOnly) {
                return new Result(target.service, target.host + ":" + target.port,
                        true, elapsed(start), 0, "TCP через Xray; MTProto/вход не проверены");
            }

            javax.net.ssl.SSLSocket ssl = null;
            try {
                javax.net.ssl.SSLSocketFactory f =
                        (javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault();
                ssl = (javax.net.ssl.SSLSocket) f.createSocket(raw, target.host, target.port, true);
                ssl.setSoTimeout(REMOTE_TIMEOUT_MS);
                javax.net.ssl.SSLParameters params = ssl.getSSLParameters();
                params.setServerNames(Collections.singletonList(new javax.net.ssl.SNIHostName(target.host)));
                ssl.setSSLParameters(params);
                ssl.startHandshake();

                if (target.tlsOnly) {
                    return new Result(target.service, target.host, true, elapsed(start), 0,
                            "TCP+TLS через Xray; API/медиа-полезная нагрузка не проверена");
                }

                OutputStream out = ssl.getOutputStream();
                String req = "GET " + target.path + " HTTP/1.1\r\n"
                        + "Host: " + target.host + "\r\n"
                        + "User-Agent: SpektrTunnelDiagnostic/3.0.2\r\n"
                        + "Accept: */*\r\n"
                        + "Connection: close\r\n\r\n";
                out.write(req.getBytes(StandardCharsets.US_ASCII));
                out.flush();

                String statusLine = readLine(ssl.getInputStream(), 2048);
                int code = parseStatus(statusLine);
                if (code > 0) {
                    // 3xx (e.g. t.me -> Telegram) is a valid web path. A 4xx/5xx
                    // is kept red, but explicitly says TCP/TLS reached the server.
                    boolean ok = code >= 200 && code < 400;
                    return new Result(target.service, target.host, ok, elapsed(start), code,
                            ok ? "TCP+TLS+HTTP через Xray"
                                    : "TCP/TLS прошли; HTTP отказал (контент сервиса не подтверждён)");
                }
                return failure(target, elapsed(start), "TLS прошёл, HTTP status не получен");
            } finally {
                if (ssl != null) {
                    try { ssl.close(); } catch (Throwable ignored) {}
                }
            }
        } catch (SocketTimeoutException e) {
            return failure(target, elapsed(start), "timeout на TCP/TLS/HTTP");
        } catch (Throwable e) {
            return failure(target, elapsed(start), errorName(e));
        } finally {
            try { raw.close(); } catch (Throwable ignored) {}
        }
    }

    /** Returns null on success, otherwise a concise SOCKS5 error. */
    private static String socks5Connect(Socket s, String host, int port) throws Exception {
        OutputStream out = s.getOutputStream();
        InputStream in = s.getInputStream();
        out.write(new byte[]{0x05, 0x01, 0x00});
        out.flush();
        byte[] method = readFully(in, 2);
        if (method[0] != 0x05 || method[1] != 0x00) return "SOCKS auth/method failed";

        byte[] ip = parseIpv4Literal(host); // never invoke Android/system DNS here
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        request.write(0x05); request.write(0x01); request.write(0x00);
        if (ip != null) {
            request.write(0x01);
            request.write(ip);
        } else {
            byte[] name = host.getBytes(StandardCharsets.US_ASCII);
            if (name.length == 0 || name.length > 255) return "invalid host";
            request.write(0x03);
            request.write(name.length);
            request.write(name);
        }
        request.write((port >>> 8) & 0xFF);
        request.write(port & 0xFF);
        out.write(request.toByteArray());
        out.flush();

        byte[] reply = readFully(in, 4);
        if (reply[0] != 0x05) return "bad SOCKS version";
        int code = reply[1] & 0xFF;
        if (code != 0) return "SOCKS connect rejected (" + code + ")";
        int atyp = reply[3] & 0xFF;
        int addrLen;
        if (atyp == 0x01) addrLen = 4;
        else if (atyp == 0x04) addrLen = 16;
        else if (atyp == 0x03) addrLen = readFully(in, 1)[0] & 0xFF;
        else return "bad SOCKS address type";
        readFully(in, addrLen + 2); // bound address + port
        return null;
    }

    private static byte[] parseIpv4Literal(String host) {
        String[] parts = host.split("\\.");
        if (parts.length != 4) return null;
        byte[] out = new byte[4];
        try {
            for (int i = 0; i < 4; i++) {
                int value = Integer.parseInt(parts[i]);
                if (value < 0 || value > 255) return null;
                out[i] = (byte) value;
            }
            return out;
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static byte[] readFully(InputStream in, int length) throws Exception {
        byte[] out = new byte[length];
        int offset = 0;
        while (offset < length) {
            int n = in.read(out, offset, length - offset);
            if (n < 0) throw new java.io.EOFException("short SOCKS response");
            offset += n;
        }
        return out;
    }

    private static String readLine(InputStream in, int maxBytes) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int previous = -1;
        while (out.size() < maxBytes) {
            int b = in.read();
            if (b < 0) break;
            if (previous == '\r' && b == '\n') break;
            if (previous >= 0) out.write(previous);
            previous = b;
        }
        return new String(out.toByteArray(), StandardCharsets.US_ASCII).trim();
    }

    private static int parseStatus(String line) {
        if (line == null || !line.startsWith("HTTP/")) return -1;
        int sp = line.indexOf(' ');
        if (sp < 0 || sp + 4 > line.length()) return -1;
        try { return Integer.parseInt(line.substring(sp + 1, sp + 4)); }
        catch (NumberFormatException ignored) { return -1; }
    }

    private static long elapsed(long start) { return Math.max(0L, System.currentTimeMillis() - start); }

    private static String errorName(Throwable t) {
        if (t instanceof javax.net.ssl.SSLHandshakeException) return "TLS handshake failed";
        if (t instanceof SocketTimeoutException) return "timeout";
        String message = t.getMessage();
        if (message == null || message.trim().isEmpty()) return t.getClass().getSimpleName();
        return t.getClass().getSimpleName() + ": " + message;
    }

    private static Result failure(Target target, long ms, String detail) {
        return new Result(target.service, target.host, false, ms, 0, detail);
    }

    private static final class Target {
        final String service;
        final String host;
        final int port;
        final String path;
        final boolean tcpOnly;
        final boolean tlsOnly;

        Target(String service, String host, int port, String path,
               boolean tcpOnly, boolean tlsOnly) {
            this.service = service;
            this.host = host;
            this.port = port;
            this.path = path;
            this.tcpOnly = tcpOnly;
            this.tlsOnly = tlsOnly;
        }
    }
}
