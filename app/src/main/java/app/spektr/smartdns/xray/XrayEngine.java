package app.spektr.smartdns.xray;

import android.content.Context;

import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Owns the native Xray-core lifecycle (AndroidLibXrayLite v26.11.26).
 *
 * Threading contract (crash-fix): startLoop/stopLoop/initCoreEnv are NEVER
 * called on the Android Main thread. All calls are dispatched to a dedicated
 * single-thread executor. The VpnService calls {@link #startForeground()}
 * immediately in onStartCommand() and only then hands work to this engine.
 */
public final class XrayEngine {

    public interface StatusListener {
        void onXrayStatus(String message);
        void onXrayError(String message);
    }

    private static final XrayEngine INSTANCE = new XrayEngine();

    public static XrayEngine get() {
        return INSTANCE;
    }

    private final ExecutorService engineExecutor =
            Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "spektr-xray-engine");
                t.setDaemon(true);
                return t;
            });

    private final AtomicBoolean initialized = new AtomicBoolean(false);
    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile CoreController controller;
    private volatile StatusListener statusListener;
    private volatile String lastConfigJson;
    private volatile VlessNode activeNode;
    private volatile long startedAtMs = 0L;

    private XrayEngine() {}

    public void setStatusListener(StatusListener listener) {
        this.statusListener = listener;
    }

    public boolean isRunning() {
        return running.get();
    }

    public VlessNode getActiveNode() {
        return activeNode;
    }

    public long getStartedAtMs() {
        return startedAtMs;
    }

    public String getLastConfigJson() {
        return lastConfigJson;
    }

    /** Must be called off the Main thread (dispatched internally). */
    public void initAsync(Context ctx) {
        engineExecutor.execute(() -> initSync(ctx));
    }

    private void initSync(Context ctx) {
        if (initialized.get()) return;
        try {
            File envDir = new File(ctx.getFilesDir(), "xray");
            if (!envDir.exists()) envDir.mkdirs();
            // gobind needs the Java context on the Go side (RunOnJvm, asset paths).
            try {
                go.Seq.setContext(ctx.getApplicationContext());
            } catch (Throwable ignored) {}
            // initCoreEnv sets up asset path + cert path for geoip/geosite.
            Libv2ray.initCoreEnv(envDir.getAbsolutePath(), "spektr-aurora");
            initialized.set(true);
            emitStatus("Xray core env ready: " + Libv2ray.checkVersionX());
        } catch (Throwable t) {
            emitError("initCoreEnv failed: " + t.getMessage());
        }
    }

    public boolean isInitialized() {
        return initialized.get();
    }

    /** Starts the core. Safe to call from any thread. */
    public void startLoopAsync(Context ctx, String configJson, int tunFd, VlessNode node) {
        engineExecutor.execute(() -> startLoopSync(ctx, configJson, tunFd, node));
    }

    /**
     * Atomic hot-swap: stopLoop() + startLoop() on the SAME tun fd.
     *
     * AndroidLibXrayLite dups the fd internally (env xray.tun.fd) and StartLoop()
     * is a silent no-op while a core is already running, so a swap MUST stop the
     * old loop first. Reusing the same fd is correct and avoids the extra
     * establish() call that v2.0 did (which could hand Android a stale route).
     */
    public void hotSwapAsync(Context ctx, String configJson, int tunFd, VlessNode node) {
        engineExecutor.execute(() -> {
            try {
                if (controller != null && running.get()) {
                    controller.stopLoop();
                    running.set(false);
                }
            } catch (Throwable t) {
                emitError("hotSwap stop failed: " + t.getMessage());
            }
            startLoopSync(ctx, configJson, tunFd, node);
        });
    }

    private void startLoopSync(Context ctx, String configJson, int tunFd, VlessNode node) {
        try {
            if (!initialized.get()) {
                initSync(ctx);
            }
            if (controller == null) {
                controller = Libv2ray.newCoreController(new CoreCallbackHandler() {
                    @Override
                    public long onEmitStatus(long code, String msg) {
                        emitStatus("[" + code + "] " + msg);
                        return 0;
                    }

                    @Override
                    public long startup() {
                        return 0;
                    }

                    @Override
                    public long shutdown() {
                        return 0;
                    }
                });
            }
            // Hot-swap: stop the old loop but CLOSE the old VpnService fd first.
            // Xray duplicates the fd internally (xray.tun.fd) and keeps reading
            // it; reusing a stale, closed fd after stopLoop is unreliable across
            // Android kernels, so the caller always passes a FRESH fd.
            if (running.get()) {
                try {
                    controller.stopLoop();
                } catch (Throwable ignored) {}
                running.set(false);
            }
            controller.startLoop(configJson, tunFd);
            running.set(true);
            lastConfigJson = configJson;
            activeNode = node;
            startedAtMs = System.currentTimeMillis();
            emitStatus("Xray loop started via " + (node != null ? node.displayName() : "node"));
        } catch (Throwable t) {
            running.set(false);
            emitError("startLoop failed: " + t.getMessage());
        }
    }

    /** Stops the core. Safe to call from any thread; runs off Main. */
    public void stopLoopAsync() {
        engineExecutor.execute(() -> {
            try {
                if (controller != null && running.get()) {
                    controller.stopLoop();
                }
            } catch (Throwable t) {
                emitError("stopLoop failed: " + t.getMessage());
            } finally {
                running.set(false);
            }
        });
    }

    /** Synchronous stop — only call from a background thread. */
    public void stopLoopSync() throws Exception {
        if (controller != null && running.get()) {
            controller.stopLoop();
        }
        running.set(false);
    }

    /** Measures delay through the running core. Background thread only. */
    public long measureDelaySync(String url) throws Exception {
        if (controller == null || !running.get()) {
            throw new IllegalStateException("Xray core is not running");
        }
        return controller.measureDelay(url);
    }

    /** Raw stats string: "tag,direction,value;..." — background thread only. */
    public String queryStatsSync() {
        try {
            if (controller == null || !running.get()) return "";
            String s = controller.queryAllOutboundTrafficStats();
            return s != null ? s : "";
        } catch (Throwable t) {
            return "";
        }
    }

    /** Native probe of a candidate config (used by VlessKeyHarvester). */
    public static long measureOutboundDelaySync(String configJson, String url) throws Exception {
        return Libv2ray.measureOutboundDelay(configJson, url);
    }

    public String checkVersion() {
        try {
            return Libv2ray.checkVersionX();
        } catch (Throwable t) {
            return "unknown";
        }
    }

    private void emitStatus(String msg) {
        StatusListener l = statusListener;
        if (l != null) {
            try {
                l.onXrayStatus(msg);
            } catch (Throwable ignored) {}
        }
    }

    private void emitError(String msg) {
        StatusListener l = statusListener;
        if (l != null) {
            try {
                l.onXrayError(msg);
            } catch (Throwable ignored) {}
        }
    }
}
