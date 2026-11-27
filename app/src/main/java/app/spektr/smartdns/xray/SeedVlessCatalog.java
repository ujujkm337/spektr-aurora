package app.spektr.smartdns.xray;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Seed pool of live-verified, clean-SNI, non-RU VLESS-REALITY nodes.
 *
 * The real keys live in SeedVlessPrivate.java, which is git-ignored: publishing
 * live keys gets them blocked within days. A build without that file simply
 * ships zero seeds and relies on the runtime harvester, which is the intended
 * behaviour for the public repository.
 *
 * Everything downstream tolerates an empty pool — NodeSelector then falls back
 * to harvested keys, and Smart-DNS mode covers the case where nothing is free.
 */
public final class SeedVlessCatalog {

    private SeedVlessCatalog() {}

    private static volatile List<VlessNode> cached;

    /**
     * Returns the bundled seed URIs, or an empty array when this build ships
     * no private keys.
     *
     * WHY REFLECTION instead of a direct field read: SeedVlessPrivate.java is
     * git-ignored, so the public sources must COMPILE without it. A direct
     * reference is a compile-time error, not a runtime one — reflection is the
     * only way to have one codebase work both with and without the key file.
     */
    private static String[] seedUris() {
        try {
            Class<?> c = Class.forName(SeedVlessCatalog.class.getPackage().getName()
                    + ".SeedVlessPrivate");
            java.lang.reflect.Field f = c.getDeclaredField("SEED_URIS");
            f.setAccessible(true);
            Object v = f.get(null);
            if (v instanceof String[]) return (String[]) v;
        } catch (Throwable ignored) {
            // No private keys in this build — expected for the public repo.
        }
        return EMPTY_URIS;
    }

    private static final String[] EMPTY_URIS = new String[0];

    public static List<VlessNode> getSeedNodes() {
        List<VlessNode> local = cached;
        if (local != null) return local;
        synchronized (SeedVlessCatalog.class) {
            if (cached != null) return cached;
            Map<String, VlessNode> dedup = new LinkedHashMap<>();
            for (String uri : seedUris()) {
                if (uri == null) continue;
                VlessNode n = VlessUriParser.parse(uri, "seed");
                if (n != null) dedup.put(n.shortIdKey(), n);
            }
            cached = Collections.unmodifiableList(new ArrayList<>(dedup.values()));
            return cached;
        }
    }

    public static VlessNode getDefaultNode() {
        List<VlessNode> seeds = getSeedNodes();
        return seeds.isEmpty() ? null : seeds.get(0);
    }

    public static int getSeedCount() {
        return getSeedNodes().size();
    }
}
