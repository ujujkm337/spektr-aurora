package app.spektr.smartdns.model;

import java.util.Arrays;

public final class DnsEndpoint {
    public final String id;
    public final String name;
    public final String displayHost;
    public final String dotHost;
    public final String dohUrl;
    public final boolean supportsDot;
    public final boolean supportsDoh;
    public final String[] bootstrapIps;
    public final RouteCategory category;
    public final String description;
    public final boolean requiresSmartProxyCheck;
    public final int priorityRank; // 0 = highest default priority
    public final boolean custom;

    // Live runtime telemetry (thread-safe volatile fields)
    public volatile int lastRttMs = -1;
    public volatile boolean healthy = true;
    public volatile boolean testedOnce = false;
    public volatile boolean smartProxyVerified = false;
    public volatile String activeProtocol = "Авто";
    public volatile int successCount = 0;
    public volatile int failCount = 0;
    public volatile long cooldownUntilMs = 0L;
    public volatile long lastCheckedMs = 0L;

    public DnsEndpoint(
            String id,
            String name,
            String displayHost,
            String dotHost,
            String dohUrl,
            boolean supportsDot,
            boolean supportsDoh,
            String[] bootstrapIps,
            RouteCategory category,
            String description,
            boolean requiresSmartProxyCheck,
            int priorityRank,
            boolean custom
    ) {
        this.id = id;
        this.name = name;
        this.displayHost = displayHost;
        this.dotHost = dotHost;
        this.dohUrl = dohUrl;
        this.supportsDot = supportsDot;
        this.supportsDoh = supportsDoh;
        this.bootstrapIps = bootstrapIps != null ? bootstrapIps : new String[0];
        this.category = category;
        this.description = description;
        this.requiresSmartProxyCheck = requiresSmartProxyCheck;
        this.priorityRank = priorityRank;
        this.custom = custom;
    }

    public synchronized void recordSuccess(int rttMs, String proto, boolean proxyVerified) {
        if (lastRttMs <= 0) {
            lastRttMs = Math.max(1, rttMs);
        } else {
            lastRttMs = Math.max(1, (int) (lastRttMs * 0.55 + rttMs * 0.45));
        }
        testedOnce = true;
        healthy = true;
        smartProxyVerified = proxyVerified;
        activeProtocol = proto;
        successCount++;
        failCount = 0;
        cooldownUntilMs = 0L;
        lastCheckedMs = System.currentTimeMillis();
    }

    public synchronized void recordFailure(long cooldownMs) {
        testedOnce = true;
        failCount++;
        healthy = false;
        cooldownUntilMs = System.currentTimeMillis() + cooldownMs;
        lastCheckedMs = System.currentTimeMillis();
    }

    public boolean isInCooldown() {
        return System.currentTimeMillis() < cooldownUntilMs;
    }

    /**
     * Lower score = better candidate for auto-selection.
     */
    public int computeSelectionScore() {
        int score = 0;
        if (!healthy) score += 80_000;
        if (isInCooldown()) score += 40_000;
        if (!testedOnce) {
            // Untested servers stay in priority order behind any verified working server
            score += 5_000 + priorityRank * 50;
            return score;
        }
        if (requiresSmartProxyCheck && !smartProxyVerified) score += 25_000;
        int rtt = (lastRttMs > 0) ? lastRttMs : 250;
        score += rtt;
        // Flagship primary configs (sync.bezmezhau.com, dns.quad9.net, dns.zapret.moe)
        // stay #1 whenever healthy and responsive (<280ms), while auto-switching if degraded.
        if (priorityRank == 0 && rtt < 280) {
            score -= 80;
        }
        score += priorityRank * 30;
        return score;
    }

    @Override
    public String toString() {
        return name + " (" + displayHost + ") " + Arrays.toString(bootstrapIps);
    }
}
