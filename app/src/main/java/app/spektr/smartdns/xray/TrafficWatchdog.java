package app.spektr.smartdns.xray;

import android.content.Context;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * "Система слежки" — live watchdog with a two-tier failover.
 *
 * TIER 1 (in-core, zero cost): the Xray config already contains up to 4 node
 * outbounds plus a leastPing balancer and a 60 s observatory. New connections
 * automatically flow to the healthiest node — no restart at all.
 *
 * TIER 2 (this class): polls outbound stats + delay every 30 s. If the whole
 * tunnel is stalled, it rebuilds the config with the next node promoted to
 * primary and hot-swaps the core on the SAME tun fd.
 *
 * v2.0 BUGS FIXED:
 *   - it called openFreshTunFd() and handed Xray a *new* VpnService descriptor,
 *     while the old one was still routed; the old code path also kept the fd
 *     that a previous loop had already read from.
 *   - it never re-armed after a successful swap, so a second stall did nothing.
 */
public final class TrafficWatchdog {

    public interface WatchdogListener {
        void onWatchdogTick(long uplinkBytes, long downlinkBytes, long delayMs);
        void onWatchdogSwap(String fromNode, String toNode, String reason);
        void onWatchdogStatus(String message);
    }

    private static final long POLL_INTERVAL_SEC = 30L;
    private static final long STALL_THRESHOLD_MS = 75_000L;
    private static final long DELAY_FAILOVER_MS = 3000L;
    private static final long MIN_SWAP_INTERVAL_MS = 20_000L;

    private final ScheduledExecutorService scheduler =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "spektr-watchdog");
                t.setDaemon(true);
                return t;
            });

    private volatile boolean enabled = true;
    private volatile boolean running = false;
    private volatile Context appContext;
    private volatile int tunFd = -1;
    private volatile VlessKeyHarvester harvester;
    private volatile WatchdogListener listener;

    private final AtomicInteger swapCount = new AtomicInteger(0);
    private volatile long lastUplink = 0L;
    private volatile long lastDownlink = 0L;
    private volatile long lastTrafficChangeMs = System.currentTimeMillis();
    private volatile long lastDelayMs = -1L;
    private volatile long lastSwapMs = 0L;
    private volatile int rotationIndex = 0;

    public void setListener(WatchdogListener l) {
        this.listener = l;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public int getSwapCount() {
        return swapCount.get();
    }

    public long getLastDelayMs() {
        return lastDelayMs;
    }

    public void start(Context ctx, int tunFd, VlessKeyHarvester harvester) {
        this.appContext = ctx.getApplicationContext();
        this.tunFd = tunFd;
        this.harvester = harvester;
        if (running) return;
        running = true;
        lastTrafficChangeMs = System.currentTimeMillis();
        scheduler.scheduleWithFixedDelay(this::tick, POLL_INTERVAL_SEC, POLL_INTERVAL_SEC, TimeUnit.SECONDS);
        emitStatus("Система слежки запущена (интервал " + POLL_INTERVAL_SEC + "с)");
    }

    public void stop() {
        running = false;
    }

    /** Called after a manual node change so the watchdog does not fight the user. */
    public void notifyManualChange(int newTunFd) {
        this.tunFd = newTunFd;
        this.lastTrafficChangeMs = System.currentTimeMillis();
        this.lastUplink = 0L;
        this.lastDownlink = 0L;
    }

    private void tick() {
        if (!running || !enabled) return;
        try {
            XrayEngine engine = XrayEngine.get();
            if (!engine.isRunning()) return;

            long[] stats = TrafficStatsParser.parse(engine.queryStatsSync());
            long uplink = stats[0];
            long downlink = stats[1];

            if (uplink != lastUplink || downlink != lastDownlink) {
                lastUplink = uplink;
                lastDownlink = downlink;
                lastTrafficChangeMs = System.currentTimeMillis();
            }

            long delay = -1L;
            try {
                delay = engine.measureDelaySync("https://www.gstatic.com/generate_204");
                lastDelayMs = delay;
            } catch (Throwable ignored) {
                lastDelayMs = -1L;
            }

            WatchdogListener l = listener;
            if (l != null) {
                try {
                    l.onWatchdogTick(uplink, downlink, delay);
                } catch (Throwable ignored) {}
            }

            long stalledFor = System.currentTimeMillis() - lastTrafficChangeMs;
            boolean stalled = stalledFor > STALL_THRESHOLD_MS;
            boolean slow = delay > DELAY_FAILOVER_MS;
            boolean cooldownOver = System.currentTimeMillis() - lastSwapMs > MIN_SWAP_INTERVAL_MS;

            if ((stalled || slow) && cooldownOver) {
                String reason = stalled
                        ? "трафик встал на " + (stalledFor / 1000) + "с"
                        : "задержка " + delay + "мс";
                hotSwap(reason);
            }
        } catch (Throwable t) {
            emitStatus("Watchdog tick error: " + t.getMessage());
        }
    }

    /**
     * Promotes the next pool node to primary and restarts the core on the SAME
     * tun fd (Xray dups the fd itself, so this is safe and preserves routing).
     */
    private void hotSwap(String reason) {
        try {
            XrayEngine engine = XrayEngine.get();
            VlessNode current = engine.getActiveNode();

            List<VlessNode> pool = new ArrayList<VlessNode>();
            if (harvester != null && !harvester.getWarmStandbyPool().isEmpty()) {
                pool.addAll(harvester.getWarmStandbyPool());
            }
            if (pool.isEmpty()) {
                pool.addAll(SeedVlessCatalog.getSeedNodes());
            }
            if (pool.isEmpty()) {
                emitStatus("Watchdog: пул пуст, swap невозможен");
                return;
            }

            // Rotate: next healthy candidate that is not the current node.
            VlessNode next = null;
            for (int i = 0; i < pool.size(); i++) {
                rotationIndex = (rotationIndex + 1) % pool.size();
                VlessNode cand = pool.get(rotationIndex);
                if (current == null || !cand.shortIdKey().equals(current.shortIdKey())) {
                    next = cand;
                    break;
                }
            }
            if (next == null) return;

            // Build the full ladder with the new node first, so a single swap
            // also refreshes the balancer set and the pinned rules.
            List<VlessNode> ladder = new ArrayList<VlessNode>();
            ladder.add(next);
            for (VlessNode n : pool) {
                if (ladder.size() >= 4) break;
                if (!n.shortIdKey().equals(next.shortIdKey())) ladder.add(n);
            }

            XrayConfigBuilder.Options opt = new XrayConfigBuilder.Options();
            String config = XrayConfigBuilder.build(ladder, opt);

            String fromName = current != null ? current.displayName() : "unknown";
            engine.hotSwapAsync(appContext, config, tunFd, next);

            swapCount.incrementAndGet();
            lastSwapMs = System.currentTimeMillis();
            lastTrafficChangeMs = System.currentTimeMillis();
            lastUplink = 0L;
            lastDownlink = 0L;

            WatchdogListener l = listener;
            if (l != null) {
                try {
                    l.onWatchdogSwap(fromName, next.displayName(), reason);
                } catch (Throwable ignored) {}
            }
            emitStatus("Переключено: " + fromName + " → " + next.displayName() + " (" + reason + ")");
        } catch (Throwable t) {
            emitStatus("Watchdog swap failed: " + t.getMessage());
        }
    }

    private void emitStatus(String msg) {
        WatchdogListener l = listener;
        if (l != null) {
            try {
                l.onWatchdogStatus(msg);
            } catch (Throwable ignored) {}
        }
    }
}
