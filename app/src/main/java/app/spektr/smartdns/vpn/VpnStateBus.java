package app.spektr.smartdns.vpn;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;

import app.spektr.smartdns.dns.BootstrapResolver;
import app.spektr.smartdns.dns.DnsServerCatalog;
import app.spektr.smartdns.dns.DomainRouter;
import app.spektr.smartdns.dns.SocketProtector;
import app.spektr.smartdns.dns.SmartParallelRouter;
import app.spektr.smartdns.dns.UpstreamTransport;
import app.spektr.smartdns.model.DnsQueryLogEntry;
import app.spektr.smartdns.model.RouteCategory;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Main-thread-dispatched reactive state bus connecting SpektrVpnService and the Aurora Borealis UI.
 */
public final class VpnStateBus {

    public enum VpnState {
        DISCONNECTED,
        CONNECTING,
        CONNECTED
    }

    public interface Listener {
        void onStateChanged(VpnState state);
        void onRoutesUpdated();
        void onNewQueryLog(DnsQueryLogEntry entry);
    }

    private static final VpnStateBus INSTANCE = new VpnStateBus();

    public static VpnStateBus get() {
        return INSTANCE;
    }

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();
    private final ArrayDeque<DnsQueryLogEntry> recentLogs = new ArrayDeque<>(140);
    private final Map<RouteCategory, Long> lastCategoryPulseMs = new EnumMap<>(RouteCategory.class);

    private volatile VpnState state = VpnState.DISCONNECTED;
    private volatile long connectedSinceMs = 0L;
    private volatile DnsServerCatalog activeCatalog;
    private volatile SmartParallelRouter activeRouter;

    // ---- Xray Super-mode live status (written by SpektrVpnService/Watchdog) ----
    private volatile String xrayNodeName = "";
    private volatile long xrayDelayMs = -1L;
    private volatile long xrayUplinkBytes = 0L;
    private volatile long xrayDownlinkBytes = 0L;
    private volatile int watchdogSwaps = 0;
    private volatile String xrayStatusLine = "";

    private VpnStateBus() {}

    public synchronized DnsServerCatalog ensureCatalog(Context ctx) {
        if (activeCatalog == null) {
            activeCatalog = new DnsServerCatalog();
            if (ctx != null) {
                PrefsManager.loadCustomServersInto(ctx, activeCatalog);
            }
        }
        return activeCatalog;
    }

    /**
     * Ensures a router exists even before VPN starts so the user can inspect/ping servers anytime.
     */
    public synchronized SmartParallelRouter ensurePreviewOrActiveRouter(Context ctx) {
        if (activeRouter != null) {
            return activeRouter;
        }
        DnsServerCatalog cat = ensureCatalog(ctx);
        DomainRouter dr = new DomainRouter(cat);
        BootstrapResolver bs = new BootstrapResolver(cat, SocketProtector.NOOP);
        UpstreamTransport tr = new UpstreamTransport(bs, SocketProtector.NOOP);
        SmartParallelRouter preview = new SmartParallelRouter(cat, dr, tr);
        applySavedPins(ctx, preview);
        attachTelemetry(preview);
        activeRouter = preview;
        return preview;
    }

    public synchronized void bindServiceRouter(Context ctx, DnsServerCatalog catalog, SmartParallelRouter router) {
        SmartParallelRouter old = this.activeRouter;
        this.activeCatalog = catalog;
        this.activeRouter = router;
        applySavedPins(ctx, router);
        attachTelemetry(router);
        if (old != null && old != router) {
            // CRASH-FIX: shutdown() closes SSLSockets — must NEVER run on Main thread.
            // (MainActivity preview router holds open DoT sockets; closing them on Main
            //  throws NetworkOnMainThreadException.) Dispatch to a background thread.
            final SmartParallelRouter stale = old;
            new Thread(() -> {
                try {
                    stale.shutdown();
                } catch (Throwable ignored) {}
            }, "spektr-router-cleanup").start();
        }
        dispatchRoutesUpdated();
    }

    public synchronized void unbindServiceRouter(SmartParallelRouter serviceRouter) {
        if (this.activeRouter == serviceRouter) {
            this.activeRouter = null;
        }
    }

    private void applySavedPins(Context ctx, SmartParallelRouter router) {
        if (ctx == null || router == null) return;
        for (RouteCategory cat : new RouteCategory[]{
                RouteCategory.AI_NEURAL, RouteCategory.YOUTUBE_MEDIA, RouteCategory.GAMING_STREAMING
        }) {
            router.setPinnedServer(cat, PrefsManager.getPinnedServerId(ctx, cat));
        }
    }

    private void attachTelemetry(SmartParallelRouter router) {
        router.setTelemetryListener(new SmartParallelRouter.TelemetryListener() {
            @Override
            public void onQueryResolved(DnsQueryLogEntry entry) {
                synchronized (recentLogs) {
                    recentLogs.addFirst(entry);
                    while (recentLogs.size() > 120) {
                        recentLogs.removeLast();
                    }
                    lastCategoryPulseMs.put(entry.category, entry.timestampMs);
                }
                mainHandler.post(() -> {
                    for (Listener l : listeners) {
                        l.onNewQueryLog(entry);
                    }
                });
            }

            @Override
            public void onActiveRoutesUpdated() {
                dispatchRoutesUpdated();
            }
        });
    }

    public VpnState getState() {
        return state;
    }

    public long getConnectedSinceMs() {
        return connectedSinceMs;
    }

    public void updateState(VpnState newState) {
        this.state = newState;
        if (newState == VpnState.CONNECTED) {
            if (connectedSinceMs == 0L) {
                connectedSinceMs = System.currentTimeMillis();
            }
        } else if (newState == VpnState.DISCONNECTED) {
            connectedSinceMs = 0L;
        }
        mainHandler.post(() -> {
            for (Listener l : listeners) {
                l.onStateChanged(newState);
            }
        });
    }

    public void dispatchRoutesUpdated() {
        mainHandler.post(() -> {
            for (Listener l : listeners) {
                l.onRoutesUpdated();
            }
        });
    }

    public List<DnsQueryLogEntry> getRecentLogsSnapshot() {
        synchronized (recentLogs) {
            return new ArrayList<>(recentLogs);
        }
    }

    public void clearLogs() {
        synchronized (recentLogs) {
            recentLogs.clear();
        }
    }

    public long getLastPulseMs(RouteCategory category) {
        synchronized (recentLogs) {
            Long val = lastCategoryPulseMs.get(category);
            return val != null ? val : 0L;
        }
    }

    // ---- Xray status accessors (UI polling) ----
    public String getXrayNodeName() { return xrayNodeName; }
    public long getXrayDelayMs() { return xrayDelayMs; }
    public long getXrayUplinkBytes() { return xrayUplinkBytes; }
    public long getXrayDownlinkBytes() { return xrayDownlinkBytes; }
    public int getWatchdogSwaps() { return watchdogSwaps; }
    public String getXrayStatusLine() { return xrayStatusLine; }

    public void updateXrayStatus(String nodeName, long delayMs, long up, long down, int swaps, String line) {
        this.xrayNodeName = nodeName != null ? nodeName : "";
        this.xrayDelayMs = delayMs;
        this.xrayUplinkBytes = up;
        this.xrayDownlinkBytes = down;
        this.watchdogSwaps = swaps;
        this.xrayStatusLine = line != null ? line : "";
    }

    public void addListener(Listener l) {
        if (l != null && !listeners.contains(l)) {
            listeners.add(l);
        }
    }

    public void removeListener(Listener l) {
        listeners.remove(l);
    }
}
