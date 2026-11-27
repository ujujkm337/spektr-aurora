package app.spektr.smartdns.xray;

/**
 * Pure-Java parser for libv2ray's outbound traffic stats string.
 *
 * Format returned by coreController.queryAllOutboundTrafficStats():
 *   "proxy,uplink,1234;proxy,downlink,5678;direct,uplink,9;"
 *
 * Kept free of Android imports so it is unit-testable on a plain JVM.
 */
public final class TrafficStatsParser {

    private TrafficStatsParser() {}

    /** Returns [uplink, downlink] summed over the "proxy" tag. */
    public static long[] parse(String raw) {
        long uplink = 0L;
        long downlink = 0L;
        if (raw == null || raw.isEmpty()) return new long[]{0L, 0L};
        for (String entry : raw.split(";")) {
            String[] parts = entry.split(",");
            if (parts.length != 3) continue;
            String tag = parts[0].trim();
            String dir = parts[1].trim();
            long val;
            try {
                val = Long.parseLong(parts[2].trim());
            } catch (NumberFormatException e) {
                continue;
            }
            if ("proxy".equals(tag)) {
                if ("uplink".equals(dir)) uplink += val;
                else if ("downlink".equals(dir)) downlink += val;
            }
        }
        return new long[]{uplink, downlink};
    }
}
