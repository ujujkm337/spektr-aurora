package app.spektr.smartdns.xray;

import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.util.Log;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Embedded Tor for native .onion support — no Orbot required.
 *
 * HOW IT WORKS IN RUSSIA (the important part):
 * Tor's own directory authorities are blocked by TSPU, so a plain Tor bootstraps
 * forever. Instead we chain it through our already-working VLESS tunnel:
 *
 *      Tor (libtor.so, SOCKS 9050) --> SOCKS5 127.0.0.1:10808 (Xray) --> VLESS --> internet
 *
 * XrayConfigBuilder detects that Tor is running and adds a "tor" outbound
 * (protocol socks -> 127.0.0.1:9050) so *.onion traffic is handed to Tor.
 * Tor reaches the network through the tunnel, which TSPU cannot block.
 *
 * Everything here is best-effort and isolated: if Tor fails, VPN traffic is
 * unaffected (fail-open).
 */
public final class TorManager {

    private static final String TAG = "SpektrTor";

    public static final int TOR_SOCKS_PORT = 9050;
    public static final int OUR_SOCKS_PORT = 10808;

    public interface TorListener {
        void onTorStatus(String status, int percent, String detail);
    }

    private static final TorManager INSTANCE = new TorManager();

    public static TorManager get() {
        return INSTANCE;
    }

    private volatile boolean enabled = false;
    private volatile boolean running = false;
    private volatile boolean bundledAvailable = false;
    private volatile String lastStatus = "off";
    private volatile int lastPercent = 0;
    private volatile boolean usingExternalOrbot = false;
    private volatile TorListener listener;
    private Context appContext;

    private TorManager() {}

    public void setListener(TorListener l) {
        this.listener = l;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public boolean isRunning() {
        return running;
    }

    public String getLastStatus() {
        return lastStatus;
    }

    public int getLastPercent() {
        return lastPercent;
    }

    public boolean isUsingExternalOrbot() {
        return usingExternalOrbot;
    }

    /** True when a Tor SOCKS port accepts connections. */
    public boolean isSocksReachable() {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", TOR_SOCKS_PORT), 700);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * Is the bundled libtor.so present in this build? Older/lite builds may
     * ship without it; then we degrade to an external Orbot.
     */
    public boolean detectBundledTor() {
        try {
            Class.forName("org.torproject.jni.TorService");
            bundledAvailable = true;
        } catch (Throwable t) {
            bundledAvailable = false;
        }
        return bundledAvailable;
    }

    /**
     * Starts Tor. Must be called AFTER the Xray tunnel is up, because Tor
     * bootstraps through it.
     */
    public void start(Context ctx) {
        appContext = ctx.getApplicationContext();
        if (!enabled) {
            report("off", 0, "Tor выключен");
            return;
        }
        if (running) return;

        // 1. External Orbot already listening? Use it, don't start a second Tor.
        if (isSocksReachable()) {
            usingExternalOrbot = true;
            running = true;
            report("ready", 100, "Использую Orbot на 127.0.0.1:" + TOR_SOCKS_PORT);
            return;
        }

        // 2. Bundled libtor?
        if (!detectBundledTor()) {
            report("unavailable", 0,
                    "Tor-библиотека не в этой сборке. Установи Orbot — Спектр подключится к нему сам.");
            return;
        }

        try {
            writeTorrc(ctx);
            // TorService lives in the ":tor" process (see manifest) and never
            // calls startForeground(), so a plain startService is correct here —
            // startForegroundService() would be killed after 5 s.
            Intent intent = new Intent();
            intent.setClassName(ctx.getPackageName(), "org.torproject.jni.TorService");
            intent.setAction(torAction(ctx, "ACTION_START", "org.torproject.jni.action.START"));
            ctx.startService(intent);
            running = true;
            report("starting", 5, "Запускаю Tor через туннель…");
            startMonitor(ctx);
        } catch (Throwable t) {
            Log.w(TAG, "start failed", t);
            report("error", 0, "Tor не запустился: " + t.getMessage());
        }
    }

    public void stop(Context ctx) {
        running = false;
        usingExternalOrbot = false;
        try {
            Intent intent = new Intent();
            intent.setClassName(ctx.getPackageName(), "org.torproject.jni.TorService");
            intent.setAction(torAction(ctx, "ACTION_STOP", "org.torproject.jni.action.STOP"));
            ctx.startService(intent);
        } catch (Throwable ignored) {}
        report("off", 0, "Tor остановлен");
    }

    /**
     * Writes a torrc that routes Tor's own traffic through our Xray SOCKS
     * bridge. Without Socks5Proxy Tor cannot bootstrap from a Russian network.
     */
    private void writeTorrc(Context ctx) {
        try {
            Class<?> svc = Class.forName("org.torproject.jni.TorService");
            File torrc = (File) svc.getMethod("getTorrc", Context.class).invoke(null, ctx);
            File defaults = (File) svc.getMethod("getDefaultsTorrc", Context.class).invoke(null, ctx);

            StringBuilder sb = new StringBuilder();
            sb.append("SOCKSPort ").append(TOR_SOCKS_PORT).append('\n');
            sb.append("HTTPTunnelPort 8118\n");
            sb.append("Socks5Proxy 127.0.0.1:").append(OUR_SOCKS_PORT).append('\n');
            sb.append("AvoidDiskWrites 1\n");
            sb.append("ClientOnly 1\n");
            sb.append("ConnectionPadding 1\n");

            File parent = torrc.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            try (FileOutputStream fos = new FileOutputStream(torrc)) {
                fos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
            }

            // torrc-defaults supplies DataDirectory/Log/RunAsDaemon. On a fresh
            // install the library has not written it yet, and Tor refuses to run
            // without it — so create a minimal one instead of leaving a hole.
            if (defaults != null && (!defaults.exists() || defaults.length() == 0)) {
                File dParent = defaults.getParentFile();
                if (dParent != null && !dParent.exists()) dParent.mkdirs();
                String d = "DataDirectory " + dParent + "\n"
                        + "Log notice stdout\n"
                        + "RunAsDaemon 0\n";
                try (FileOutputStream fos = new FileOutputStream(defaults)) {
                    fos.write(d.getBytes(StandardCharsets.UTF_8));
                }
            }
            Log.i(TAG, "torrc written: " + torrc.getAbsolutePath());
        } catch (Throwable t) {
            Log.w(TAG, "writeTorrc failed", t);
        }
    }

    /** Polls Tor's bootstrap progress and reports it to the UI. */
    private void startMonitor(Context ctx) {
        Thread t = new Thread(() -> {
            for (int i = 0; i < 60; i++) { // up to ~3 minutes
                if (!running) return;
                int pct = queryBootstrapProgress();
                if (pct >= 100) {
                    report("ready", 100, "Tor готов — .onion доступны");
                    return;
                }
                if (pct > 0) {
                    report("bootstrapping", pct, "Tor: " + pct + "%");
                } else if (isSocksReachable()) {
                    report("ready", 100, "Tor SOCKS готов");
                    return;
                }
                sleep(3000);
            }
            report("timeout", 0, "Tor не поднялся. Попробуй Orbot или выключи Tor-модуль.");
        }, "spektr-tor-monitor");
        t.setDaemon(true);
        t.start();
    }

    /**
     * Tor publishes a bootstrap percentage on its control port. We ask the
     * service for it through jtorctl rather than shelling out.
     */
    private int queryBootstrapProgress() {
        // 1) Preferred: the service's own control connection (same process only).
        try {
            Class<?> c = Class.forName("org.torproject.jni.TorService");
            java.lang.reflect.Method getInfo = c.getMethod("getInfo", String.class);
            java.lang.reflect.Method getInstance = c.getMethod("getInstance");
            Object svc = getInstance.invoke(null);
            if (svc != null && getInfo.invoke(svc, "status/bootstrap-phase") != null) {
                String s = String.valueOf(getInfo.invoke(svc, "status/bootstrap-phase"));
                return parseProgress(s);
            }
        } catch (Throwable ignored) {
            // service runs in another process — fall through to sockets
        }
        // 2) Control socket / port 9051 if Tor opens one.
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress("127.0.0.1", 9051), 800);
            sock.setSoTimeout(2500);
            sock.getOutputStream().write("AUTHENTICATE\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            byte[] buf = new byte[2048];
            int n = sock.getInputStream().read(buf);
            if (n > 0) return parseProgress(new String(buf, 0, n, StandardCharsets.US_ASCII));
        } catch (Throwable ignored) {}
        return 0;
    }

    private static int parseProgress(String s) {
        int i = s.indexOf("PROGRESS=");
        if (i < 0) return 0;
        int j = i + 9;
        StringBuilder sb = new StringBuilder();
        while (j < s.length() && Character.isDigit(s.charAt(j))) sb.append(s.charAt(j++));
        try {
            return Integer.parseInt(sb.toString());
        } catch (Exception e) {
            return 0;
        }
    }

    /** Real .onion reachability probe (used by diagnostics and self-test hints). */
    public boolean probeOnion() {
        if (!isSocksReachable()) return false;
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", TOR_SOCKS_PORT), 1500);
            s.setSoTimeout(15000);
            byte[] host = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion".getBytes(StandardCharsets.UTF_8);
            s.getOutputStream().write(new byte[]{0x05, 0x01, 0x00});
            byte[] r = new byte[2];
            if (s.getInputStream().read(r) != 2 || r[1] != 0) return false;
            byte[] req = new byte[7 + host.length];
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3;
            req[4] = (byte) host.length;
            System.arraycopy(host, 0, req, 5, host.length);
            req[5 + host.length] = (byte) 0;
            req[6 + host.length] = (byte) 80;
            s.getOutputStream().write(req);
            byte[] rep = new byte[4];
            if (s.getInputStream().read(rep) != 4) return false;
            return rep[1] == 0;
        } catch (Throwable t) {
            return false;
        }
    }

    /** Standard check endpoint through Tor (only meaningful inside the app). */
    public static String buildTorProbeConfig() {
        return "{\"outbounds\":[{\"tag\":\"tor\",\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"127.0.0.1\",\"port\":"
                + TOR_SOCKS_PORT + "}]}}]}";
    }

    /** Reads TorService.ACTION_START/ACTION_STOP (ACTION_STOP is private in the lib). */
    private static String torAction(Context ctx, String field, String fallback) {
        try {
            Class<?> c = Class.forName("org.torproject.jni.TorService");
            java.lang.reflect.Field f = c.getDeclaredField(field);
            f.setAccessible(true);
            Object v = f.get(null);
            if (v instanceof String && !((String) v).isEmpty()) return (String) v;
        } catch (Throwable ignored) {}
        return fallback;
    }

    private void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void report(String status, int percent, String detail) {
        lastStatus = status;
        lastPercent = percent;
        TorListener l = listener;
        if (l != null) {
            try {
                l.onTorStatus(status, percent, detail);
            } catch (Throwable ignored) {}
        }
    }
}
