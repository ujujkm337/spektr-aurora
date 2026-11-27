package app.spektr.smartdns.model;

public final class DnsQueryLogEntry {
    public final long timestampMs;
    public final String domain;
    public final String qtypeName;
    public final RouteCategory category;
    public final String serverHost;
    public final String protocol;
    public final int latencyMs;
    public final String resolvedSummary;
    public final boolean cached;

    public DnsQueryLogEntry(
            long timestampMs,
            String domain,
            String qtypeName,
            RouteCategory category,
            String serverHost,
            String protocol,
            int latencyMs,
            String resolvedSummary,
            boolean cached
    ) {
        this.timestampMs = timestampMs;
        this.domain = domain;
        this.qtypeName = qtypeName;
        this.category = category;
        this.serverHost = serverHost;
        this.protocol = protocol;
        this.latencyMs = latencyMs;
        this.resolvedSummary = resolvedSummary;
        this.cached = cached;
    }
}
