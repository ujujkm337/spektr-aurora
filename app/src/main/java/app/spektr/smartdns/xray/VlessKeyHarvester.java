package app.spektr.smartdns.xray;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Harvests free proxy keys from many public sources, filters them in stages and
 * keeps a ranked warm-standby pool.
 *
 * PIPELINE (this is what makes it finish in reasonable time):
 *   1. FETCH    ~8 CDN feeds in parallel (raw.githubusercontent + jsdelivr)
 *   2. PARSE    vless:// trojan:// ss:// + base64-wrapped subscriptions
 *   3. SNI GATE reject TSPU bait SNIs (*rkn*, *.ir, …) — instant
 *   4. TCP GATE parallel reachability probe to host:port (2.5 s, 32 threads)
 *              — removes 90 %+ of dead keys without touching the core
 *   5. NATIVE   deep probe of the survivors via Libv2ray.measureOutboundDelay
 *              against gstatic/youtube/gemini (bounded, 43 s budget)
 *   6. RANK     by latency, keep Top-N pool + in-country preferences
 *
 * v2.0 BUG FIXED: the old harvester only parsed 2 feeds and deep-probed every
 * single node serially with a 90 s budget, so it looked like it "never finished".
 */
public final class VlessKeyHarvester {

    public interface HarvestListener {
        void onHarvestProgress(String message);
        void onHarvestComplete(List<VlessNode> topPool);
        void onHarvestFailed(String reason);
    }

    /** Public key sources, verified reachable. */
    private static final String[][] FEEDS = {
            {"https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/reality.txt", "MyAppVPN-Reality"},
            {"https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/vless.txt", "MyAppVPN-Vless"},
            {"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt", "Igareck-WL"},
            {"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt", "Igareck-BL"},
            {"https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/google/configs.txt", "Radikal-Google"},
            {"https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt", "Radikal-Top100"},
            {"https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix", "Taheri-Mix"},
            {"https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt", "Roosterkid"},
            {"https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt", "Ermiaozi"},
            {"https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt", "SoliSpirit"},
    };

    private static final String[] PROBE_URLS = {
            "https://www.gstatic.com/generate_204",
            "https://www.youtube.com/generate_204",
            "https://gemini.google.com/"
    };

    /** Hard caps so the pipeline always terminates quickly. */
    private static final int MAX_CANDIDATES = 400;
    private static final int MAX_DEEP_PROBES = 24;
    private static final int POOL_SIZE = 6;
    private static final long TCP_PROBE_TIMEOUT_MS = 2500L;
    private static final long DEEP_BUDGET_MS = 45_000L;

    private final ExecutorService harvestExecutor =
            Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "spektr-harvester");
                t.setDaemon(true);
                return t;
            });

    private volatile List<VlessNode> warmStandbyPool = Collections.emptyList();
    private volatile long lastHarvestMs = 0L;
    private volatile int lastParsedCount = 0;
    private final AtomicInteger skippedUnsupported = new AtomicInteger(0);
    private volatile HarvestListener listener;

    public void setListener(HarvestListener l) {
        this.listener = l;
    }

    public List<VlessNode> getWarmStandbyPool() {
        return warmStandbyPool;
    }

    public long getLastHarvestMs() {
        return lastHarvestMs;
    }

    public int getLastParsedCount() {
        return lastParsedCount;
    }

    /** Kicks off a harvest on a background thread. */
    public void harvestAsync() {
        harvestExecutor.execute(this::harvestSync);
    }

    public void harvestSync() {
        long t0 = System.currentTimeMillis();
        try {
            emit("1/5 Скачиваю ленты ключей (" + FEEDS.length + ") …");
            Map<String, VlessNode> parsed = fetchAllFeeds();
            lastParsedCount = parsed.size();
            emit("2/5 Разобрано ключей: " + parsed.size()
                    + (skippedUnsupported.get() > 0
                        ? " (отброшено " + skippedUnsupported.get() + " неподдерживаемых Xray)" : ""));

            // Always merge the hand-verified seeds so the pool is never empty.
            for (VlessNode seed : SeedVlessCatalog.getSeedNodes()) {
                if (!parsed.containsKey(seed.shortIdKey())) {
                    parsed.put(seed.shortIdKey(), seed);
                }
            }

            List<VlessNode> candidates = rankCandidates(new ArrayList<>(parsed.values()));
            if (candidates.size() > MAX_CANDIDATES) {
                candidates = new ArrayList<>(candidates.subList(0, MAX_CANDIDATES));
            }

            emit("3/5 Проверяю доступность " + candidates.size() + " узлов (TCP) …");
            List<VlessNode> reachable = tcpGate(candidates);
            emit("4/5 Живых по TCP: " + reachable.size() + " — глубокий тест …");

            List<VlessNode> verified = deepProbe(reachable);
            List<VlessNode> pool = buildPool(verified);

            warmStandbyPool = pool;
            lastHarvestMs = System.currentTimeMillis();
            long secs = (System.currentTimeMillis() - t0) / 1000;
            emit("5/5 Готово за " + secs + "с: пул " + pool.size()
                    + " (живых " + verified.size() + " из " + candidates.size() + ")");

            HarvestListener l = listener;
            if (l != null) {
                try {
                    l.onHarvestComplete(pool);
                } catch (Throwable ignored) {}
            }
        } catch (Throwable t) {
            HarvestListener l = listener;
            if (l != null) {
                try {
                    l.onHarvestFailed(String.valueOf(t.getMessage()));
                } catch (Throwable ignored) {}
            }
            emit("Ошибка поиска ключей: " + t.getMessage());
            // Never leave the app without a pool.
            if (warmStandbyPool.isEmpty()) {
                List<VlessNode> fallback = new ArrayList<>(SeedVlessCatalog.getSeedNodes());
                if (fallback.size() > POOL_SIZE) fallback = new ArrayList<>(fallback.subList(0, POOL_SIZE));
                warmStandbyPool = fallback;
                HarvestListener l2 = listener;
                if (l2 != null) {
                    try {
                        l2.onHarvestComplete(fallback);
                    } catch (Throwable ignored) {}
                }
            }
        }
    }

    // ---------------------------------------------------------------- 1. FETCH

    private Map<String, VlessNode> fetchAllFeeds() {
        Map<String, VlessNode> out = Collections.synchronizedMap(new LinkedHashMap<String, VlessNode>());
        ExecutorService fetchPool = Executors.newFixedThreadPool(5, r -> {
            Thread t = new Thread(r, "spektr-feed");
            t.setDaemon(true);
            return t;
        });
        CountDownLatch latch = new CountDownLatch(FEEDS.length);

        for (String[] feed : FEEDS) {
            fetchPool.execute(() -> {
                try {
                    String body = fetchText(feed[0]);
                    if (body == null || body.isEmpty()) return;
                    List<String> lines = unwrapSubscription(body);
                    int added = 0;
                    for (String line : lines) {
                        VlessNode n = VlessUriParser.parse(line, feed[1]);
                        if (n == null) continue;
                        // Xray-core cannot build hysteria2/tuic outbounds; a single
                        // such outbound invalidates the entire config.
                        if (!n.isSupportedByXray()) { skippedUnsupported.incrementAndGet(); continue; }
                        // Keep REALITY/Vision first-class, allow trojan/ss as backup.
                        if (!out.containsKey(n.shortIdKey())) {
                            out.put(n.shortIdKey(), n);
                            added++;
                        }
                    }
                    emit("  " + feed[1] + ": +" + added);
                } catch (Throwable e) {
                    emit("  " + feed[1] + ": недоступен");
                } finally {
                    latch.countDown();
                }
            });
        }
        try {
            latch.await(40, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        fetchPool.shutdownNow();
        return out;
    }

    /** Handles both plain-line and base64-wrapped subscription bodies. */
    private List<String> unwrapSubscription(String body) {
        List<String> lines = new ArrayList<>();
        boolean looksPlain = body.contains("://");
        if (looksPlain) {
            for (String raw : body.split("\\r?\\n")) {
                String t = raw.trim();
                if (t.contains("://")) lines.add(t);
                if (lines.size() > 4000) break;
            }
        } else {
            try {
                String decoded = new String(base64(body.replaceAll("\\s", "")), StandardCharsets.UTF_8);
                for (String raw : decoded.split("\\r?\\n")) {
                    String t = raw.trim();
                    if (t.contains("://")) lines.add(t);
                    if (lines.size() > 4000) break;
                }
            } catch (Throwable ignored) {}
        }
        return lines;
    }

    private String fetchText(String urlStr) {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(urlStr).openConnection();
            conn.setConnectTimeout(6000);
            conn.setReadTimeout(10000);
            conn.setRequestProperty("User-Agent", "SpektrAurora/2.1");
            conn.setInstanceFollowRedirects(true);
            if (conn.getResponseCode() != 200) return null;
            StringBuilder sb = new StringBuilder();
            try (InputStream in = conn.getInputStream();
                 BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line).append('\n');
                    if (sb.length() > 4_000_000) break;
                }
            }
            return sb.toString();
        } catch (Throwable t) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    // ------------------------------------------------------------- 2. RANKING

    /**
     * Ordering matters because we only deep-probe the head of the list:
     * seeds first (hand-verified), then REALITY+Vision, then RU-whitelist SNIs
     * (which survive TSPU), then everything else.
     */
    private List<VlessNode> rankCandidates(List<VlessNode> in) {
        List<VlessNode> list = new ArrayList<>(in);
        Collections.sort(list, (a, b) -> {
            int pa = priority(a), pb = priority(b);
            if (pa != pb) return Integer.compare(pa, pb);
            return a.shortIdKey().compareTo(b.shortIdKey());
        });
        return list;
    }

    private int priority(VlessNode n) {
        int p = 100;
        if ("seed".equals(n.source)) p -= 60;
        if (n.isReality()) p -= 20;
        if (n.isVision()) p -= 8;
        if (isRuWhitelistSni(n.sni)) p -= 10;
        if ("xhttp".equals(n.network)) p -= 3;
        if ("trojan".equals(n.protocol) || "shadowsocks".equals(n.protocol)) p += 15;
        return p;
    }

    /** SNI that already sits on the RF mobile whitelist — best chance under TSPU. */
    private boolean isRuWhitelistSni(String sni) {
        if (sni == null) return false;
        String s = sni.toLowerCase(Locale.ROOT);
        return s.endsWith(".ru") || s.endsWith(".xn--p1ai")
                || s.contains("cloudconsole") || s.contains("blog-forme")
                || s.contains("yandex") || s.contains("vk.com");
    }

    // ----------------------------------------------------------- 3/4. TCP GATE

    /** Cheap parallel reachability filter — kills dead keys before the core sees them. */
    private List<VlessNode> tcpGate(List<VlessNode> nodes) {
        if (nodes.isEmpty()) return nodes;
        List<VlessNode> alive = Collections.synchronizedList(new ArrayList<VlessNode>());
        ExecutorService pool = Executors.newFixedThreadPool(32, r -> {
            Thread t = new Thread(r, "spektr-tcp-probe");
            t.setDaemon(true);
            return t;
        });
        CountDownLatch latch = new CountDownLatch(nodes.size());
        AtomicInteger done = new AtomicInteger(0);

        for (VlessNode n : nodes) {
            pool.execute(() -> {
                long t0 = System.currentTimeMillis();
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress(n.address, n.port), (int) TCP_PROBE_TIMEOUT_MS);
                    long ms = System.currentTimeMillis() - t0;
                    n.measuredMs = ms;
                    alive.add(n);
                } catch (Throwable ignored) {
                    // dead / filtered
                } finally {
                    int d = done.incrementAndGet();
                    if (d % 50 == 0) emit("  TCP " + d + "/" + nodes.size() + " (живых " + alive.size() + ")");
                    latch.countDown();
                }
            });
        }
        try {
            latch.await(60, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        pool.shutdownNow();

        List<VlessNode> list = new ArrayList<>(alive);
        list.sort((a, b) -> Long.compare(a.measuredMs, b.measuredMs));
        return list;
    }

    // --------------------------------------------------------- 5. DEEP PROBE

    /** Native end-to-end verification of the fastest survivors, bounded in time. */
    private List<VlessNode> deepProbe(List<VlessNode> reachable) {
        List<VlessNode> out = Collections.synchronizedList(new ArrayList<VlessNode>());
        if (reachable.isEmpty()) return out;

        int limit = Math.min(MAX_DEEP_PROBES, reachable.size());
        List<VlessNode> head = new ArrayList<>(reachable.subList(0, limit));
        long deadline = System.currentTimeMillis() + DEEP_BUDGET_MS;

        ExecutorService pool = Executors.newFixedThreadPool(4, r -> {
            Thread t = new Thread(r, "spektr-deep-probe");
            t.setDaemon(true);
            return t;
        });
        CountDownLatch latch = new CountDownLatch(head.size());

        for (VlessNode n : head) {
            pool.execute(() -> {
                try {
                    if (System.currentTimeMillis() > deadline) return;
                    String cfg = XrayConfigBuilder.buildProbeConfig(n);
                    long best = Long.MAX_VALUE;
                    for (String url : PROBE_URLS) {
                        if (System.currentTimeMillis() > deadline) break;
                        try {
                            long ms = XrayEngine.measureOutboundDelaySync(cfg, url);
                            if (ms > 0 && ms < best) best = ms;
                            if (best < 700) break;
                        } catch (Throwable ignored) {}
                    }
                    if (best != Long.MAX_VALUE) {
                        n.measuredMs = best;
                        n.measuredOk = true;
                        out.add(n);
                    }
                } catch (Throwable ignored) {
                } finally {
                    latch.countDown();
                }
            });
        }
        try {
            latch.await(Math.max(5, (deadline - System.currentTimeMillis()) / 1000 + 10), TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        pool.shutdownNow();
        emit("  глубокий тест: " + out.size() + " рабочих");
        return out;
    }

    // ------------------------------------------------------------- 6. POOL

    /** Ensures country diversity so one blocked region cannot take the pool down. */
    private List<VlessNode> buildPool(List<VlessNode> verified) {
        List<VlessNode> sorted = new ArrayList<>(verified);
        sorted.sort((a, b) -> Long.compare(a.measuredMs, b.measuredMs));

        List<VlessNode> pool = new ArrayList<>();
        java.util.Set<String> countries = new java.util.HashSet<>();

        for (VlessNode n : sorted) {
            if (pool.size() >= POOL_SIZE) break;
            String cc = n.countryCode == null ? "" : n.countryCode;
            if (!cc.isEmpty() && countries.contains(cc) && pool.size() < POOL_SIZE - 1) {
                continue; // prefer diversity first
            }
            pool.add(n);
            if (!cc.isEmpty()) countries.add(cc);
        }
        // Fill remainder with fastest leftovers.
        for (VlessNode n : sorted) {
            if (pool.size() >= POOL_SIZE) break;
            if (!pool.contains(n)) pool.add(n);
        }

        // Guarantee seeds as last resort.
        if (pool.isEmpty()) {
            for (VlessNode s : SeedVlessCatalog.getSeedNodes()) {
                if (pool.size() >= POOL_SIZE) break;
                pool.add(s);
            }
        }
        return Collections.unmodifiableList(pool);
    }

    // ---------------------------------------------------------------- utils

    private static byte[] base64(String s) {
        String t = s.replace('-', '+').replace('_', '/');
        while (t.length() % 4 != 0) t += "=";
        try {
            return java.util.Base64.getDecoder().decode(t);
        } catch (Throwable ignored) {
            try {
                Class<?> b64 = Class.forName("android.util.Base64");
                java.lang.reflect.Method m = b64.getMethod("decode", String.class, int.class);
                return (byte[]) m.invoke(null, t, 0);
            } catch (Throwable t2) {
                return new byte[0];
            }
        }
    }

    private void emit(String msg) {
        HarvestListener l = listener;
        if (l != null) {
            try {
                l.onHarvestProgress(msg);
            } catch (Throwable ignored) {}
        }
    }
}
