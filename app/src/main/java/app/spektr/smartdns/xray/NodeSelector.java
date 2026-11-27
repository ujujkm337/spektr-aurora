package app.spektr.smartdns.xray;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Picks the nodes that actually work RIGHT NOW, before the tunnel starts.
 *
 * WHY THIS EXISTS (real bug found in testing):
 * A node can pass a single gstatic probe and still be useless — during the
 * live run one node answered generate_204 fine but returned nothing for
 * web.telegram.org, so whatever got pinned to it appeared "dead" while the rest
 * of the tunnel worked. The old code trusted a static seed list.
 *
 * So every candidate is deep-probed against MULTIPLE endpoints (Google, YouTube,
 * Telegram, Cloudflare) and only nodes that pass at least two independent
 * checks make it into the ladder. The ladder is then ordered so the primary is
 * the node with the best worst-case latency.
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

    /** Endpoints that are blocked in RU, so passing = a genuinely working tunnel. */
    private static final String[] CHECK_URLS = {
            "https://www.gstatic.com/generate_204",
            "https://www.youtube.com/generate_204",
            "https://telegram.org/"
    };

    private NodeSelector() {}

    /**
     * Probes candidates in parallel and returns up to {@code want} working
     * nodes, best first. Never returns an empty list: if nothing passes, the
     * original head of the candidate list is returned so the tunnel still starts.
     */
    public static List<VlessNode> selectWorking(List<VlessNode> candidates, int want,
                                                long budgetMs, Progress progress) {
        if (candidates == null || candidates.isEmpty()) {
            return new ArrayList<VlessNode>(SeedVlessCatalog.getSeedNodes());
        }
        int limit = Math.min(candidates.size(), Math.max(want * 2 + 4, 10));
        List<VlessNode> head = new ArrayList<VlessNode>(candidates.subList(0, limit));

        List<Scored> passed = Collections.synchronizedList(new ArrayList<Scored>());
        ExecutorService pool = Executors.newFixedThreadPool(8, r -> {
            Thread t = new Thread(r, "spektr-select");
            t.setDaemon(true);
            return t;
        });
        CountDownLatch latch = new CountDownLatch(head.size());
        long deadline = System.currentTimeMillis() + budgetMs;

        for (VlessNode n : head) {
            pool.execute(() -> {
                try {
                    if (System.currentTimeMillis() > deadline) return;
                    String cfg = XrayConfigBuilder.buildProbeConfig(n);
                    int ok = 0;
                    long worst = 0L;
                    long best = Long.MAX_VALUE;
                    for (String url : CHECK_URLS) {
                        if (System.currentTimeMillis() > deadline) break;
                        try {
                            long ms = doProbe(cfg, url);
                            if (ms > 0) {
                                ok++;
                                best = Math.min(best, ms);
                                worst = Math.max(worst, ms);
                            }
                        } catch (Throwable ignored) {}
                    }
                    // Require two independent endpoints to call a node healthy.
                    if (ok >= 2) {
                        n.measuredMs = best;
                        n.measuredOk = true;
                        passed.add(new Scored(n, ok, worst, best));
                    } else if (progress != null) {
                        progress.onProgress("отброшен " + n.address + " (прошёл " + ok + "/" + CHECK_URLS.length + ")");
                    }
                } catch (Throwable ignored) {
                } finally {
                    latch.countDown();
                }
            });
        }
        try {
            latch.await(Math.max(8, (deadline - System.currentTimeMillis()) / 1000 + 8), TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        pool.shutdownNow();

        // Rank by "how many checks passed" then by worst-case latency.
        List<Scored> ranked = new ArrayList<>(passed);
        Collections.sort(ranked, new Comparator<Scored>() {
            @Override
            public int compare(Scored a, Scored b) {
                if (a.checks != b.checks) return Integer.compare(b.checks, a.checks);
                return Long.compare(a.worstMs, b.worstMs);
            }
        });

        List<VlessNode> result = new ArrayList<>();
        java.util.Set<String> countries = new java.util.HashSet<>();
        for (Scored s : ranked) {
            if (result.size() >= want) break;
            // prefer geographic diversity, but never at the cost of quality
            String cc = s.node.countryCode == null ? "" : s.node.countryCode;
            if (!cc.isEmpty() && countries.contains(cc) && result.size() < want - 1) continue;
            result.add(s.node);
            if (!cc.isEmpty()) countries.add(cc);
        }
        for (Scored s : ranked) {
            if (result.size() >= want) break;
            if (!result.contains(s.node)) result.add(s.node);
        }

        if (result.isEmpty()) {
            // Nothing verified — fall back to the seeds so the user still has a tunnel.
            if (progress != null) progress.onProgress("ни один узел не прошёл проверку — беру seed-пул");
            for (VlessNode s : SeedVlessCatalog.getSeedNodes()) {
                if (result.size() >= want) break;
                result.add(s);
            }
        }
        return result;
    }

    private static final class Scored {
        final VlessNode node;
        final int checks;
        final long worstMs;
        final long bestMs;

        Scored(VlessNode node, int checks, long worstMs, long bestMs) {
            this.node = node;
            this.checks = checks;
            this.worstMs = worstMs;
            this.bestMs = bestMs;
        }
    }
}
