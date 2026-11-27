package app.spektr.smartdns.xray;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * Verifies that the Xray local bridge (SOCKS5 on 127.0.0.1:10808) is really
 * serving traffic — i.e. that the "tun" inbound was accepted and the proxy
 * outbound actually connected. Used to auto-rollback to Smart-DNS mode when
 * the native core could not take the VpnService fd.
 *
 * Pure Java (no Android imports) so it runs in the JVM self-test too.
 */
public final class XrayHealthChecker {

    private XrayHealthChecker() {}

    public static final int DEFAULT_SOCKS_PORT = 10808;

    /** Full SOCKS5 handshake + CONNECT to {host}:{port}. True if the tunnel works. */
    public static boolean probeSocks5(String host, int port, String targetHost, int targetPort,
                                      int connectTimeoutMs, int readTimeoutMs) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            socket.setSoTimeout(readTimeoutMs);

            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();

            // 1. Method negotiation: version 5, one method (0x00 no-auth)
            out.write(new byte[]{0x05, 0x01, 0x00});
            out.flush();
            byte[] methodResp = readFully(in, 2);
            if (methodResp == null || methodResp[0] != 0x05 || methodResp[1] != 0x00) {
                return false;
            }

            // 2. CONNECT request: VER CMD RSV ATYP
            byte[] hostBytes = targetHost.getBytes("UTF-8");
            byte[] req = new byte[7 + hostBytes.length];
            req[0] = 0x05; // version
            req[1] = 0x01; // CONNECT
            req[2] = 0x00; // reserved
            req[3] = 0x03; // domain name
            req[4] = (byte) hostBytes.length;
            System.arraycopy(hostBytes, 0, req, 5, hostBytes.length);
            req[5 + hostBytes.length] = (byte) ((targetPort >> 8) & 0xFF);
            req[6 + hostBytes.length] = (byte) (targetPort & 0xFF);
            out.write(req);
            out.flush();

            // 3. Reply: VER REP RSV ATYP BND.ADDR BND.PORT
            byte[] head = readFully(in, 4);
            if (head == null || head[0] != 0x05) return false;
            if (head[1] != 0x00) return false; // 0x00 = succeeded
            int atyp = head[3];
            int skip;
            if (atyp == 0x01) skip = 4 + 2;
            else if (atyp == 0x04) skip = 16 + 2;
            else if (atyp == 0x03) {
                byte[] l = readFully(in, 1);
                if (l == null) return false;
                skip = (l[0] & 0xFF) + 2;
            } else {
                return false;
            }
            return readFully(in, skip) != null;
        } catch (IOException e) {
            return false;
        }
    }

    /** Convenience: probe the default local bridge against a small HTTP endpoint. */
    public static boolean probeDefaultBridge(int timeoutMs) {
        return probeSocks5("127.0.0.1", DEFAULT_SOCKS_PORT, "www.gstatic.com", 80,
                timeoutMs, timeoutMs);
    }

    /**
     * Waits up to totalWaitMs for the bridge to come up, polling every 700 ms.
     * Xray needs a moment to bind the inbound and dial the first connection.
     */
    public static boolean waitForBridge(int totalWaitMs) {
        long deadline = System.currentTimeMillis() + totalWaitMs;
        while (System.currentTimeMillis() < deadline) {
            if (probeDefaultBridge(1800)) return true;
            try {
                Thread.sleep(700);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
    }

    private static byte[] readFully(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int r = in.read(buf, off, len - off);
            if (r < 0) return null;
            off += r;
        }
        return buf;
    }
}
