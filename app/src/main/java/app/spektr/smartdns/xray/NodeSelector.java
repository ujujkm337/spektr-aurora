package app.spektr.smartdns.xray;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Selects nodes on the real device network and keeps separate, tested pools
 * for services with different reachability (Telegram, YouTube, Gemini).
 *
 * v3.0 used "2 of 3 probes" and Xray's built-in observatory probed only gstatic.
 * A node could therefore be healthy for Google yet broken for Telegram, and
 * still enter Telegram's generic leastPing pool. This selector tests each
 * important origin, then gives Xray only the nodes that passed that origin.
 */
public final class NodeSelector {

    public interface Progress {
        void onProgress(String message);
    }

    /** Pluggable probe backend so the selection logic can be tested off-device. */
    public interface Prober {
        long probe(String configJson, String url) throws Exception;
    }

    private static volatile Prober prober;

    /** Test seam only; production always uses the native bridge. */
    public static void setProber(Prober p) { prober = p; }

    private static long doProbe(String cfg, String url) throws Exception {
        Prober p = prober;
        return p != null ? p.probe(cfg, url) : XrayEngine.measureOutboundDelaySync(cfg, url);
    }

    private static final int CHECK_HEALTH = 0;
    private static final int CHECK_YOUTUBE = 1;
    private static final int CHECK_TELEGRAM_APP = 2;
    private static final int CHECK_TELEGRAM_WEB = 3;
    private static final int CHECK_GEMINI = 4;
    private static final int CHECK_CHATGPT = 5;

    /** Six probes per candidate: same origin groups as the routing rules. */
    private static final String[] CHECK_URLS = {
            "https://www.gstatic.com/generate_204", // Xray observatory health anchor
            "https://www.youtube.com/generate_204",
            // Proxy-node precheck only: Telegram's Android app uses raw DC IPs,
            // not this website. MeasureOutboundDelay accepts only HTTP 200/204;
            // api.telegram.org/ redirects (302), so use telegram.org (200).
            // Live diagnostics separately test several Telegram DC TCP routes.
            "https://telegram.org/",
            "https://web.telegram.org/",
            "https://gemini.google.com/",
            "https://chatgpt.com/"                 // control: preserve the working service
    };

    private NodeSelector() {}

    /** Per-service result plus the union of nodes to declare in Xray. */
    public static final class Selection {
        public final List<VlessNode> ladder;
        public final List<VlessNode> generalNodes;
        public final List<VlessNode> telegramAppNodes;
        public final List<VlessNode> telegramWebNodes;
        public final List<VlessNode> youtubeNodes;
        public final List<VlessNode> geminiNodes;
        public final List<VlessNode> chatgptNodes;

        private Selection(List<VlessNode> ladder,
                          List<VlessNode> telegramAppNodes,
                          List<VlessNode> telegramWebNodes,
                          List<VlessNode> youtubeNodes,
                          List<VlessNode> geminiNodes,
                          List<VlessNode> chatgptNodes) {
            this.ladder = new ArrayList<VlessNode>(ladder);
            this.generalNodes = new ArrayList<VlessNode>(ladder);
            this.telegramAppNodes = new ArrayList<VlessNode>(telegramAppNodes);
            this.telegramWebNodes = new ArrayList<VlessNode>(telegramWebNodes);
            this.youtubeNodes = new ArrayList<VlessNode>(youtubeNodes);
            this.geminiNodes = new ArrayList<VlessNode>(geminiNodes);
            this.chatgptNodes = new ArrayList<VlessNode>(chatgptNodes);
        }

        public String summary() {
            return "TG-DC кандидаты " + telegramAppNodes.size()
                    + " (предпроверка telegram.org), TG-веб/ссылки " + telegramWebNodes.size()
                    + ", YouTube " + youtubeNodes.size()
                    + ", Gemini " + geminiNodes.size()
                    + ", ChatGPT " + chatgptNodes.size();
        }
    }

    /** Backwards-compatible API returning the union of service-tested nodes. */
    public static List<VlessNode> selectWorking(List<VlessNode> candidates, int want,
                                                long budgetMs, Progress progress) {
        return selectForServices(candidates, want, budgetMs, progress).ladder;
    }

    /**
     * Tests a bounded pool in parallel. Each candidate uses one short Xray
     * probe at a time; the total number of temporary native cores is capped at
     * five concurrently, since AndroidLibXrayLite creates a core per probe URL.
     */
    public static Selection selectForServices(List<VlessNode> candidates, int want,
                                              long budgetMs, Progress progress) {
        List<VlessNode> source = candidates;
        if (source == null || source.isEmpty()) {
            source = new ArrayList<VlessNode>(SeedVlessCatalog.getSeedNodes());
        }
        if (source == null || source.isEmpty()) {
            return new Selection(Collections.<VlessNode>emptyList(),
                    Collections.<VlessNode>emptyList(), Collections.<VlessNode>emptyList(),
                    Collections.<VlessNode>emptyList(), Collections.<VlessNode>emptyList(),
                    Collections.<VlessNode>emptyList());
        }

        int safeWant = Math.max(1, Math.min(want, 8));
        // Bound both elapsed time and native-core load on mobile devices.
        int limit = Math.min(source.size(), 5);
        List<VlessNode> head = new ArrayList<VlessNode>(source.subList(0, limit));

        List<Scored> checked = Collections.synchronizedList(new ArrayList<Scored>());
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(5, head.size()), r -> {
            Thread t = new Thread(r, "spektr-select");
            t.setDaemon(true);
            return t;
        });
        CountDownLatch latch = new CountDownLatch(head.size());
        long deadline = System.currentTimeMillis() + Math.max(1000L, budgetMs);

        for (VlessNode n : head) {
            pool.execute(() -> {
                try {
                    if (System.currentTimeMillis() >= deadline) return;
                    String cfg = XrayConfigBuilder.buildProbeConfig(n);
                    long[] delays = new long[CHECK_URLS.length];
                    int passed = 0;
                    long worst = 0L;
                    for (int i = 0; i < CHECK_URLS.length; i++) {
                        if (System.currentTimeMillis() >= deadline) break;
                        long ms = -1L;
                        try { ms = doProbe(cfg, CHECK_URLS[i]); } catch (Throwable ignored) {}
                        delays[i] = ms;
                        if (ms > 0) {
                            passed++;
                            worst = Math.max(worst, ms);
                        }
                    }
                    boolean healthOk = delays[CHECK_HEALTH] > 0;
                    boolean hasUsefulService = delays[CHECK_YOUTUBE] > 0
                            || delays[CHECK_TELEGRAM_APP] > 0
                            || delays[CHECK_TELEGRAM_WEB] > 0
                            || delays[CHECK_GEMINI] > 0
                            || delays[CHECK_CHATGPT] > 0;
                    // Xray's runtime observatory uses gstatic, so a node which
                    // fails this probe would be ignored by leastPing regardless.
                    if (healthOk && hasUsefulService) {
                        n.measuredMs = delays[CHECK_HEALTH];
                        n.measuredOk = true;
                        checked.add(new Scored(n, delays, passed, worst));
                        if (progress != null) {
                            progress.onProgress("проверен " + n.displayName()
                                    + " · TG-origin " + yesNo(delays[CHECK_TELEGRAM_APP])
                                    + ", TG-web " + yesNo(delays[CHECK_TELEGRAM_WEB])
                                    + ", YouTube " + yesNo(delays[CHECK_YOUTUBE])
                                    + ", Gemini " + yesNo(delays[CHECK_GEMINI])
                                    + ", ChatGPT " + yesNo(delays[CHECK_CHATGPT]));
                        }
                    } else if (progress != null) {
                        progress.onProgress("отброшен " + n.displayName()
                                + " (health " + yesNo(delays[CHECK_HEALTH])
                                + ", сервисов " + passed + "/" + CHECK_URLS.length + ")");
                    }
                } catch (Throwable ignored) {
                } finally {
                    latch.countDown();
                }
            });
        }

        try {
            long remaining = Math.max(0L, deadline - System.currentTimeMillis());
            latch.await(remaining, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        pool.shutdownNow();

        List<Scored> ranked = new ArrayList<Scored>(checked);
        Collections.sort(ranked, new Comparator<Scored>() {
            @Override public int compare(Scored a, Scored b) {
                if (a.passed != b.passed) return Integer.compare(b.passed, a.passed);
                return Long.compare(a.worstMs, b.worstMs);
            }
        });

        List<VlessNode> ladder = new ArrayList<VlessNode>();
        // Reserve one best candidate per critical service. The generic pool
        // uses this union too, so ChatGPT remains represented as a control case.
        addBest(ladder, ranked, CHECK_TELEGRAM_APP, safeWant);
        addBest(ladder, ranked, CHECK_TELEGRAM_WEB, safeWant);
        addBest(ladder, ranked, CHECK_YOUTUBE, safeWant);
        addBest(ladder, ranked, CHECK_GEMINI, safeWant);
        addBest(ladder, ranked, CHECK_CHATGPT, safeWant);
        addBest(ladder, ranked, CHECK_HEALTH, safeWant);

        Set<String> countries = new HashSet<String>();
        for (VlessNode n : ladder) {
            if (n.countryCode != null && !n.countryCode.isEmpty()) countries.add(n.countryCode);
        }
        for (Scored s : ranked) {
            if (ladder.size() >= safeWant - 1) break;
            String cc = s.node.countryCode == null ? "" : s.node.countryCode;
            if (cc.isEmpty() || !countries.contains(cc)) {
                addUnique(ladder, s.node);
                if (!cc.isEmpty()) countries.add(cc);
            }
        }
        for (Scored s : ranked) {
            if (ladder.size() >= safeWant) break;
            addUnique(ladder, s.node);
        }

        if (ladder.isEmpty()) {
            // No verified node on this carrier. Keep the tunnel best-effort but
            // leave service pools empty so the fallback is visible in status.
            if (progress != null) progress.onProgress("нет подтверждённых узлов — пробую исходный список");
            for (VlessNode n : head) {
                if (ladder.size() >= safeWant) break;
                addUnique(ladder, n);
            }
            if (ladder.isEmpty()) {
                for (VlessNode n : SeedVlessCatalog.getSeedNodes()) {
                    if (ladder.size() >= safeWant) break;
                    addUnique(ladder, n);
                }
            }
        }

        return new Selection(ladder,
                filter(ladder, ranked, CHECK_TELEGRAM_APP),
                filter(ladder, ranked, CHECK_TELEGRAM_WEB),
                filter(ladder, ranked, CHECK_YOUTUBE),
                filter(ladder, ranked, CHECK_GEMINI),
                filter(ladder, ranked, CHECK_CHATGPT));
    }

    private static String yesNo(long ms) { return ms > 0 ? "да" : "нет"; }

    private static void addBest(List<VlessNode> out, List<Scored> ranked, int check, int max) {
        Scored best = null;
        for (Scored s : ranked) {
            if (s.delays[check] <= 0) continue;
            if (best == null || s.delays[check] < best.delays[check]) best = s;
        }
        if (best != null && out.size() < max) addUnique(out, best.node);
    }

    private static void addUnique(List<VlessNode> out, VlessNode node) {
        if (node == null) return;
        for (VlessNode present : out) {
            if (present.shortIdKey().equals(node.shortIdKey())) return;
        }
        out.add(node);
    }

    private static List<VlessNode> filter(List<VlessNode> ladder, List<Scored> ranked, int check) {
        List<VlessNode> out = new ArrayList<VlessNode>();
        for (VlessNode node : ladder) {
            for (Scored s : ranked) {
                if (s.node.shortIdKey().equals(node.shortIdKey()) && s.delays[check] > 0) {
                    out.add(node);
                    break;
                }
            }
        }
        return out;
    }

    private static final class Scored {
        final VlessNode node;
        final long[] delays;
        final int passed;
        final long worstMs;

        Scored(VlessNode node, long[] delays, int passed, long worstMs) {
            this.node = node;
            this.delays = delays;
            this.passed = passed;
            this.worstMs = worstMs;
        }
    }
}
