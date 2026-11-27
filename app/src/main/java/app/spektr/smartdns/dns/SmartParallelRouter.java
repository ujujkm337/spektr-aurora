package app.spektr.smartdns.dns;

import app.spektr.smartdns.model.DnsEndpoint;
import app.spektr.smartdns.model.DnsQueryLogEntry;
import app.spektr.smartdns.model.RouteCategory;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Core parallel Smart-DNS orchestrator:
 *  - Routes AI, YouTube/Telegram/Web, Gaming/Spotify, and Domestic RU queries simultaneously in parallel.
 *  - Shields Smart-DNS AI/Gaming domains from IPv6 (AAAA) & Type 65 (HTTPS/ECH) geo-leaks.
 *  - Performs hedged parallel failover (<650ms) and rejects 0.0.0.0 sinkholes & unproxied AI responses.
 *  - Continuously benchmarks and auto-selects the best healthy config per category.
 */
public final class SmartParallelRouter {

    public interface TelemetryListener {
        void onQueryResolved(DnsQueryLogEntry entry);
        void onActiveRoutesUpdated();
    }

    private static final class CacheEntry {
        final byte[] wireResponse;
        final String serverHost;
        final String resolvedSummary;
        final long expiresAtMs;

        CacheEntry(byte[] wireResponse, String serverHost, String resolvedSummary, long expiresAtMs) {
            this.wireResponse = wireResponse;
            this.serverHost = serverHost;
            this.resolvedSummary = resolvedSummary;
            this.expiresAtMs = expiresAtMs;
        }
    }

    public static final class ServiceCheckResult {
        public final String serviceName;
        public final String testDomain;
        public final RouteCategory category;
        public final boolean ok;
        public final String viaServer;
        public final String resolvedIp;
        public final int latencyMs;

        public ServiceCheckResult(
                String serviceName,
                String testDomain,
                RouteCategory category,
                boolean ok,
                String viaServer,
                String resolvedIp,
                int latencyMs
        ) {
            this.serviceName = serviceName;
            this.testDomain = testDomain;
            this.category = category;
            this.ok = ok;
            this.viaServer = viaServer;
            this.resolvedIp = resolvedIp;
            this.latencyMs = latencyMs;
        }
    }

    private final DnsServerCatalog catalog;
    private final DomainRouter domainRouter;
    private final UpstreamTransport transport;
    private final ExecutorService workerPool;
    private final ScheduledExecutorService probeScheduler;

    private final Map<String, CacheEntry> dnsCache = Collections.synchronizedMap(
            new LinkedHashMap<String, CacheEntry>(1024, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, CacheEntry> eldest) {
                    return size() > 2048;
                }
            }
    );

    private final Map<String, CompletableFuture<byte[]>> inflightQueries = new ConcurrentHashMap<>();
    private final Map<RouteCategory, String> manualPinnedIds = new ConcurrentHashMap<>();

    private final AtomicLong totalQueries = new AtomicLong(0);
    private final AtomicLong cacheHits = new AtomicLong(0);
    private final AtomicLong aiQueries = new AtomicLong(0);
    private final AtomicLong ytQueries = new AtomicLong(0);
    private final AtomicLong gameQueries = new AtomicLong(0);
    private final AtomicLong ruQueries = new AtomicLong(0);

    private volatile TelemetryListener listener;
    private volatile boolean probingNow = false;

    public SmartParallelRouter(
            DnsServerCatalog catalog,
            DomainRouter domainRouter,
            UpstreamTransport transport
    ) {
        this.catalog = catalog;
        this.domainRouter = domainRouter;
        this.transport = transport;

        AtomicInteger tid = new AtomicInteger(1);
        this.workerPool = Executors.newFixedThreadPool(24, r -> {
            Thread t = new Thread(r, "spektr-dns-" + tid.getAndIncrement());
            t.setDaemon(true);
            return t;
        });
        this.probeScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "spektr-prober");
            t.setDaemon(true);
            return t;
        });
    }

    public void setTelemetryListener(TelemetryListener listener) {
        this.listener = listener;
    }

    public void setPinnedServer(RouteCategory category, String endpointIdOrNullForAuto) {
        if (endpointIdOrNullForAuto == null || endpointIdOrNullForAuto.isEmpty()) {
            manualPinnedIds.remove(category);
        } else {
            manualPinnedIds.put(category, endpointIdOrNullForAuto);
        }
        dnsCache.clear();
        notifyRoutesUpdated();
    }

    public String getPinnedServerId(RouteCategory category) {
        return manualPinnedIds.get(category);
    }

    public void clearCache() {
        dnsCache.clear();
    }

    public long getTotalQueries() { return totalQueries.get(); }
    public long getCacheHits() { return cacheHits.get(); }
    public long getAiQueries() { return aiQueries.get(); }
    public long getYtQueries() { return ytQueries.get(); }
    public long getGameQueries() { return gameQueries.get(); }
    public long getRuQueries() { return ruQueries.get(); }
    public boolean isProbingNow() { return probingNow; }

    /**
     * Starts periodic background health & latency auto-selection checks.
     */
    public void startAutoHealthMonitor() {
        probeScheduler.scheduleWithFixedDelay(this::runHealthProbesSafe, 0, 90, TimeUnit.SECONDS);
    }

    public void triggerImmediateProbeAsync() {
        workerPool.submit(this::runHealthProbesSafe);
    }

    /**
     * Returns the currently active #1 best endpoint for a given category.
     */
    public DnsEndpoint getActivePrimaryEndpoint(RouteCategory category) {
        List<DnsEndpoint> ranked = getRankedCandidates(category, null);
        return ranked.isEmpty() ? null : ranked.get(0);
    }

    public List<DnsEndpoint> getRankedCandidates(RouteCategory category, String domainHint) {
        List<DnsEndpoint> list = new ArrayList<>(catalog.getEndpointsForCategory(category));
        if (list.isEmpty()) return list;

        String pinnedId = manualPinnedIds.get(category);
        boolean supercellRoblox = category == RouteCategory.GAMING_STREAMING
                && domainRouter.isSupercellOrRoblox(domainHint);

        list.sort(Comparator.comparingInt(ep -> {
            if (pinnedId != null && pinnedId.equals(ep.id)) {
                return -100_000;
            }
            int score = ep.computeSelectionScore();
            // Supercell (Brawl Stars / Clash Royale) & Roblox game servers are actively proxied by Bezmezhau & Semqka
            if (supercellRoblox && (ep.id.equals("game_bezmezhau") || ep.id.equals("game_semqka"))) {
                score -= 250;
            }
            return score;
        }));
        return list;
    }

    /**
     * Resolves a raw UDP DNS query packet from the TUN interface asynchronously on the worker pool.
     */
    public ExecutorService getWorkerPool() {
        return workerPool;
    }

    public byte[] resolveDnsPacket(byte[] rawQuery) {
        DnsWireUtils.ParsedQuestion pq = DnsWireUtils.parseQuestion(rawQuery);
        if (pq == null) {
            return null;
        }

        totalQueries.incrementAndGet();
        RouteCategory category = domainRouter.classify(pq.qname);
        incrementCategoryCounter(category);

        // 1. Smart-DNS Geo-Leak & ECH Shield for SNI-proxied categories (AI_NEURAL & GAMING_STREAMING):
        // Suppress Type 65 (HTTPS / ECH / ipv4hint / QUIC h3) and Type 28 (AAAA IPv6) so clients
        // connect cleanly over TCP:443 TLS with SNI directly to the Smart-DNS proxy IPv4!
        if (category == RouteCategory.AI_NEURAL || category == RouteCategory.GAMING_STREAMING) {
            if (pq.qtype == DnsWireUtils.TYPE_HTTPS
                    || pq.qtype == DnsWireUtils.TYPE_SVCB
                    || pq.qtype == DnsWireUtils.TYPE_AAAA) {
                return DnsWireUtils.buildEmptyNoErrorResponse(rawQuery, pq);
            }
        }

        // 2. Fast LRU + TTL cache lookup
        String cacheKey = category.name() + ":" + pq.qtype + ":" + pq.qname;
        long now = System.currentTimeMillis();
        CacheEntry hit = dnsCache.get(cacheKey);
        if (hit != null) {
            if (now < hit.expiresAtMs) {
                cacheHits.incrementAndGet();
                byte[] clientResp = DnsWireUtils.finalizeResponseForClient(hit.wireResponse, pq.txId, 1420);
                if (pq.qtype == DnsWireUtils.TYPE_A) {
                    emitLog(pq, category, hit.serverHost, "КЭШ", 0, hit.resolvedSummary, true);
                }
                return clientResp;
            } else {
                dnsCache.remove(cacheKey);
            }
        }

        // 3. In-flight request coalescing for simultaneous identical queries
        CompletableFuture<byte[]> existingFlight = inflightQueries.get(cacheKey);
        if (existingFlight != null) {
            try {
                byte[] sharedResp = existingFlight.get(3500, TimeUnit.MILLISECONDS);
                if (sharedResp != null) {
                    return DnsWireUtils.finalizeResponseForClient(sharedResp, pq.txId, 1420);
                }
            } catch (Exception ignored) {}
        }

        CompletableFuture<byte[]> myFlight = new CompletableFuture<>();
        inflightQueries.put(cacheKey, myFlight);
        try {
            byte[] upstreamResp = resolveUncached(rawQuery, pq, category, cacheKey);
            myFlight.complete(upstreamResp);
            if (upstreamResp != null) {
                return DnsWireUtils.finalizeResponseForClient(upstreamResp, pq.txId, 1420);
            }
            return DnsWireUtils.buildServFailResponse(rawQuery, pq);
        } finally {
            inflightQueries.remove(cacheKey, myFlight);
        }
    }

    private byte[] resolveUncached(
            byte[] rawQuery,
            DnsWireUtils.ParsedQuestion pq,
            RouteCategory category,
            String cacheKey
    ) {
        // Domestic RU / Banking / Gov direct path
        if (category == RouteCategory.RU_DIRECT || category == RouteCategory.BOOTSTRAP_INTERNAL) {
            try {
                UpstreamTransport.TransportResponse tr = transport.executeDomesticDirect(rawQuery);
                DnsWireUtils.DnsInspectResult insp = DnsWireUtils.inspectResponse(tr.dnsBytes);
                if (insp.valid) {
                    String summary = insp.ipv4Answers.isEmpty() ? "OK" : insp.ipv4Answers.get(0);
                    dnsCache.put(cacheKey, new CacheEntry(
                            tr.dnsBytes, "напрямую РФ", summary,
                            System.currentTimeMillis() + insp.minTtlSeconds * 1000L
                    ));
                    if (category == RouteCategory.RU_DIRECT && pq.qtype == DnsWireUtils.TYPE_A) {
                        emitLog(pq, category, "напрямую РФ", tr.protocolUsed, tr.elapsedMs, summary, false);
                    }
                    return tr.dnsBytes;
                }
            } catch (IOException ignored) {
                // Fall back to YOUTUBE_MEDIA encrypted pool if domestic UDP/DoH had a hiccup
            }
        }

        RouteCategory effectivePool = (category == RouteCategory.RU_DIRECT || category == RouteCategory.BOOTSTRAP_INTERNAL)
                ? RouteCategory.YOUTUBE_MEDIA
                : category;

        List<DnsEndpoint> candidates = getRankedCandidates(effectivePool, pq.qname);
        if (candidates.isEmpty()) {
            return null;
        }

        // Hedged multi-server execution:
        // Try primary #1 first; if slow (>650ms) or invalid/sinkhole/unproxied, race #2 and #3!
        DnsEndpoint primary = candidates.get(0);
        CompletableFuture<AttemptOutcome> f1 = CompletableFuture.supplyAsync(
                () -> trySingleEndpoint(primary, rawQuery, pq, effectivePool), workerPool
        );

        AttemptOutcome winner = null;
        try {
            AttemptOutcome first = f1.get(650, TimeUnit.MILLISECONDS);
            if (first != null && first.accepted) {
                winner = first;
            }
        } catch (Exception timeoutOrErr) {
            // Primary exceeded 650ms hedge threshold -> fire backup #2 in parallel while keeping #1 alive!
        }

        if (winner == null && candidates.size() >= 2) {
            DnsEndpoint second = candidates.get(1);
            CompletableFuture<AttemptOutcome> f2 = CompletableFuture.supplyAsync(
                    () -> trySingleEndpoint(second, rawQuery, pq, effectivePool), workerPool
            );
            CompletableFuture<Object> any = CompletableFuture.anyOf(f1, f2);
            try {
                any.get(2400, TimeUnit.MILLISECONDS);
            } catch (Exception ignored) {}

            if (f1.isDone()) {
                try {
                    AttemptOutcome o1 = f1.getNow(null);
                    if (o1 != null && o1.accepted) winner = o1;
                } catch (Exception ignored) {}
            }
            if (winner == null) {
                try {
                    AttemptOutcome o2 = f2.get(1800, TimeUnit.MILLISECONDS);
                    if (o2 != null && o2.accepted) winner = o2;
                } catch (Exception ignored) {}
            }
        } else if (winner == null) {
            try {
                AttemptOutcome o1 = f1.get(2400, TimeUnit.MILLISECONDS);
                if (o1 != null && o1.accepted) winner = o1;
            } catch (Exception ignored) {}
        }

        // Deep fallback through #3 and #4 if both #1 and #2 failed on this ISP
        if (winner == null) {
            for (int i = 2; i < Math.min(5, candidates.size()); i++) {
                AttemptOutcome fallbackOutcome = trySingleEndpoint(candidates.get(i), rawQuery, pq, effectivePool);
                if (fallbackOutcome.accepted) {
                    winner = fallbackOutcome;
                    break;
                }
            }
        }

        if (winner != null) {
            String summary = winner.inspect.ipv4Answers.isEmpty()
                    ? (winner.inspect.rcode == 0 ? "OK" : "RCODE:" + winner.inspect.rcode)
                    : winner.inspect.ipv4Answers.get(0);
            dnsCache.put(cacheKey, new CacheEntry(
                    winner.response.dnsBytes,
                    winner.endpoint.displayHost,
                    summary,
                    System.currentTimeMillis() + winner.inspect.minTtlSeconds * 1000L
            ));
            if (pq.qtype == DnsWireUtils.TYPE_A || pq.qtype == DnsWireUtils.TYPE_AAAA) {
                emitLog(
                        pq,
                        effectivePool,
                        winner.endpoint.displayHost,
                        winner.response.protocolUsed,
                        winner.response.elapsedMs,
                        summary,
                        false
                );
            }
            return winner.response.dnsBytes;
        }

        return null;
    }

    private static final class AttemptOutcome {
        final DnsEndpoint endpoint;
        final UpstreamTransport.TransportResponse response;
        final DnsWireUtils.DnsInspectResult inspect;
        final boolean accepted;

        AttemptOutcome(
                DnsEndpoint endpoint,
                UpstreamTransport.TransportResponse response,
                DnsWireUtils.DnsInspectResult inspect,
                boolean accepted
        ) {
            this.endpoint = endpoint;
            this.response = response;
            this.inspect = inspect;
            this.accepted = accepted;
        }
    }

    private AttemptOutcome trySingleEndpoint(
            DnsEndpoint ep,
            byte[] rawQuery,
            DnsWireUtils.ParsedQuestion pq,
            RouteCategory pool
    ) {
        try {
            UpstreamTransport.TransportResponse tr = transport.executeEncrypted(ep, rawQuery);
            DnsWireUtils.DnsInspectResult insp = DnsWireUtils.inspectResponse(tr.dnsBytes);
            if (!insp.valid) {
                ep.recordFailure(20_000L);
                return new AttemptOutcome(ep, tr, insp, false);
            }
            // Reject sinkholes (e.g. 0.0.0.0 from restricted servers) and SERVFAIL/REFUSED
            if (insp.hasSinkholeIp || insp.rcode == 2 || insp.rcode == 5) {
                ep.recordFailure(45_000L);
                notifyRoutesUpdated();
                return new AttemptOutcome(ep, tr, insp, false);
            }
            // Verify AI flagship queries actually returned a Smart-DNS proxy IP, not raw geo-blocked IP
            if (pool == RouteCategory.AI_NEURAL && pq.qtype == DnsWireUtils.TYPE_A
                    && DnsWireUtils.isUnproxiedFlagshipAiResponse(pq.qname, insp.ipv4Answers)) {
                ep.recordSuccess(tr.elapsedMs, tr.protocolUsed, false);
                notifyRoutesUpdated();
                return new AttemptOutcome(ep, tr, insp, false);
            }

            ep.recordSuccess(tr.elapsedMs, tr.protocolUsed, ep.smartProxyVerified);
            return new AttemptOutcome(ep, tr, insp, true);
        } catch (Exception e) {
            ep.recordFailure(30_000L);
            notifyRoutesUpdated();
            return new AttemptOutcome(ep, null, null, false);
        }
    }

    /**
     * Benchmarks all configured DNS servers in parallel to find the fastest working configs
     * for the user's current ISP / mobile operator.
     */
    public void runHealthProbesSafe() {
        if (probingNow) return;
        probingNow = true;
        notifyRoutesUpdated();
        try {
            List<DnsEndpoint> all = catalog.getAllEndpoints();
            List<CompletableFuture<Void>> tasks = new ArrayList<>(all.size());
            for (DnsEndpoint ep : all) {
                tasks.add(CompletableFuture.runAsync(() -> probeEndpoint(ep), workerPool));
            }
            CompletableFuture.allOf(tasks.toArray(new CompletableFuture[0]))
                    .get(8, TimeUnit.SECONDS);
        } catch (Exception ignored) {
        } finally {
            probingNow = false;
            notifyRoutesUpdated();
        }
    }

    private void probeEndpoint(DnsEndpoint ep) {
        String testDomain;
        if (ep.category == RouteCategory.AI_NEURAL) {
            testDomain = "gemini.google.com";
        } else if (ep.category == RouteCategory.GAMING_STREAMING) {
            testDomain = "open.spotify.com";
        } else {
            testDomain = "www.youtube.com";
        }
        byte[] q = DnsWireUtils.buildQuery(testDomain, DnsWireUtils.TYPE_A, 0x2026);
        try {
            // First query warms TLS 1.3 / HTTP2 session and verifies proxy correctness
            UpstreamTransport.TransportResponse tr = transport.executeEncrypted(ep, q);
            DnsWireUtils.DnsInspectResult insp = DnsWireUtils.inspectResponse(tr.dnsBytes);
            if (!insp.valid || insp.rcode != 0 || insp.ipv4Answers.isEmpty() || insp.hasSinkholeIp) {
                ep.recordFailure(60_000L);
                return;
            }
            boolean proxyOk = true;
            if (ep.category == RouteCategory.AI_NEURAL) {
                proxyOk = !DnsWireUtils.isUnproxiedFlagshipAiResponse(testDomain, insp.ipv4Answers);
            }
            // Measure warm session RTT on the active persistent connection for accurate steady-state ping
            int measuredMs = tr.elapsedMs;
            try {
                UpstreamTransport.TransportResponse warm = transport.executeEncrypted(ep, q);
                if (warm.elapsedMs > 0 && warm.elapsedMs < measuredMs) {
                    measuredMs = warm.elapsedMs;
                }
            } catch (Exception ignored) {}
            ep.recordSuccess(measuredMs, tr.protocolUsed, proxyOk);
        } catch (Exception e) {
            ep.recordFailure(45_000L);
        }
    }

    /**
     * Runs an interactive 1-click end-to-end verification across key services (Gemini, ChatGPT,
     * Claude, Grok, YouTube, Telegram, Spotify, Brawl Stars) for the user's diagnostic panel.
     */
    public List<ServiceCheckResult> runFullServiceDiagnostics() {
        String[][] targets = new String[][]{
                {"Google Gemini (App + Web)", "gemini.google.com"},
                {"ChatGPT / OpenAI", "chatgpt.com"},
                {"Claude AI (Anthropic)", "claude.ai"},
                {"Grok (xAI)", "grok.com"},
                {"YouTube Video", "www.youtube.com"},
                {"Telegram", "t.me"},
                {"Spotify", "open.spotify.com"},
                {"Brawl Stars / Supercell", "gamea.brawlstarsgame.com"}
        };
        List<CompletableFuture<ServiceCheckResult>> futures = new ArrayList<>(targets.length);
        for (String[] item : targets) {
            final String label = item[0];
            final String domain = item[1];
            futures.add(CompletableFuture.supplyAsync(() -> {
                long t0 = System.nanoTime();
                RouteCategory cat = domainRouter.classify(domain);
                byte[] q = DnsWireUtils.buildQuery(domain, DnsWireUtils.TYPE_A, 0x55AA);
                // Bypass cache for genuine live test
                DnsWireUtils.ParsedQuestion pq = DnsWireUtils.parseQuestion(q);
                byte[] resp = resolveUncached(q, pq, cat, "diag:" + System.nanoTime() + ":" + domain);
                int ms = Math.max(1, (int) ((System.nanoTime() - t0) / 1_000_000L));
                DnsWireUtils.DnsInspectResult insp = DnsWireUtils.inspectResponse(resp);
                DnsEndpoint primary = getRankedCandidates(cat, domain).isEmpty()
                        ? null : getRankedCandidates(cat, domain).get(0);
                String via = primary != null ? primary.displayHost : "авто";
                if (insp.valid && insp.rcode == 0 && !insp.ipv4Answers.isEmpty() && !insp.hasSinkholeIp) {
                    return new ServiceCheckResult(label, domain, cat, true, via, insp.ipv4Answers.get(0), ms);
                } else {
                    return new ServiceCheckResult(label, domain, cat, false, via, "Ошибка ответа", ms);
                }
            }, workerPool));
        }
        List<ServiceCheckResult> results = new ArrayList<>(targets.length);
        for (CompletableFuture<ServiceCheckResult> f : futures) {
            try {
                results.add(f.get(6, TimeUnit.SECONDS));
            } catch (Exception e) {
                results.add(new ServiceCheckResult("Сервис", "-", RouteCategory.YOUTUBE_MEDIA, false, "-", "Таймаут", 6000));
            }
        }
        return results;
    }

    private void incrementCategoryCounter(RouteCategory category) {
        switch (category) {
            case AI_NEURAL:
                aiQueries.incrementAndGet();
                break;
            case YOUTUBE_MEDIA:
                ytQueries.incrementAndGet();
                break;
            case GAMING_STREAMING:
                gameQueries.incrementAndGet();
                break;
            case RU_DIRECT:
                ruQueries.incrementAndGet();
                break;
            default:
                break;
        }
    }

    private void emitLog(
            DnsWireUtils.ParsedQuestion pq,
            RouteCategory category,
            String serverHost,
            String proto,
            int latencyMs,
            String summary,
            boolean cached
    ) {
        TelemetryListener l = this.listener;
        if (l != null) {
            String badgeDomain = domainRouter.detectServiceLabel(pq.qname) + " • " + pq.qname;
            l.onQueryResolved(new DnsQueryLogEntry(
                    System.currentTimeMillis(),
                    badgeDomain,
                    DnsWireUtils.qtypeToString(pq.qtype),
                    category,
                    serverHost,
                    proto,
                    latencyMs,
                    summary,
                    cached
            ));
        }
    }

    private void notifyRoutesUpdated() {
        TelemetryListener l = this.listener;
        if (l != null) {
            l.onActiveRoutesUpdated();
        }
    }

    public void shutdown() {
        probeScheduler.shutdownNow();
        workerPool.shutdownNow();
        transport.shutdown();
    }
}
