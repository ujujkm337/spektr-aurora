package app.spektr.smartdns.vpn;

import android.content.Context;
import android.content.SharedPreferences;

import app.spektr.smartdns.dns.DnsServerCatalog;
import app.spektr.smartdns.model.DnsEndpoint;
import app.spektr.smartdns.model.RouteCategory;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Locale;

/**
 * Persists user preferences, optional manual server pins, Russian banking split-bypass setting,
 * and custom user-added DoH/DoT DNS servers.
 */
public final class PrefsManager {

    private static final String PREFS_NAME = "spektr_smartdns_prefs";
    private static final String KEY_RU_BYPASS = "ru_apps_bypass_enabled";
    private static final String KEY_PIN_PREFIX = "pinned_server_";
    private static final String KEY_CUSTOM_SERVERS = "custom_dns_servers_json";
    private static final String KEY_ULTRA_MODE = "ultra_mode_enabled";
    private static final String KEY_WATCHDOG = "watchdog_enabled";
    private static final String KEY_FRAGMENT = "dpi_fragment_enabled";
    private static final String KEY_CUSTOM_VLESS = "custom_vless_uri";
    private static final String KEY_ACTIVE_VLESS = "active_vless_uri";
    private static final String KEY_TOR = "tor_enabled";

    private PrefsManager() {}

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    public static boolean isRuAppsBypassEnabled(Context ctx) {
        return prefs(ctx).getBoolean(KEY_RU_BYPASS, true);
    }

    public static void setRuAppsBypassEnabled(Context ctx, boolean enabled) {
        prefs(ctx).edit().putBoolean(KEY_RU_BYPASS, enabled).apply();
    }

    /** Super-mode (Ultra): Xray Full TUN + DPI Fragment + Auto-VLESS + Tor bridge. Default ON. */
    public static boolean isUltraModeEnabled(Context ctx) {
        return prefs(ctx).getBoolean(KEY_ULTRA_MODE, true);
    }

    public static void setUltraModeEnabled(Context ctx, boolean enabled) {
        prefs(ctx).edit().putBoolean(KEY_ULTRA_MODE, enabled).apply();
    }

    /** Live Watchdog ("Система слежки") auto-failover. Default ON. */
    public static boolean isWatchdogEnabled(Context ctx) {
        return prefs(ctx).getBoolean(KEY_WATCHDOG, true);
    }

    public static void setWatchdogEnabled(Context ctx, boolean enabled) {
        prefs(ctx).edit().putBoolean(KEY_WATCHDOG, enabled).apply();
    }

    /** Embedded Tor for .onion. Default OFF (opt-in: it is slow by design). */
    public static boolean isTorEnabled(Context ctx) {
        return prefs(ctx).getBoolean(KEY_TOR, false);
    }

    public static void setTorEnabled(Context ctx, boolean enabled) {
        prefs(ctx).edit().putBoolean(KEY_TOR, enabled).apply();
    }

    public static boolean isFragmentEnabled(Context ctx) {
        return prefs(ctx).getBoolean(KEY_FRAGMENT, true);
    }

    public static void setFragmentEnabled(Context ctx, boolean enabled) {
        prefs(ctx).edit().putBoolean(KEY_FRAGMENT, enabled).apply();
    }

    public static String getCustomVlessUri(Context ctx) {
        return prefs(ctx).getString(KEY_CUSTOM_VLESS, null);
    }

    public static void setCustomVlessUri(Context ctx, String uri) {
        SharedPreferences.Editor ed = prefs(ctx).edit();
        if (uri == null || uri.trim().isEmpty()) {
            ed.remove(KEY_CUSTOM_VLESS);
        } else {
            ed.putString(KEY_CUSTOM_VLESS, uri.trim());
        }
        ed.apply();
    }

    public static String getActiveVlessUri(Context ctx) {
        return prefs(ctx).getString(KEY_ACTIVE_VLESS, null);
    }

    public static void setActiveVlessUri(Context ctx, String uri) {
        prefs(ctx).edit().putString(KEY_ACTIVE_VLESS, uri).apply();
    }

    public static String getPinnedServerId(Context ctx, RouteCategory category) {
        return prefs(ctx).getString(KEY_PIN_PREFIX + category.name(), null);
    }

    public static void setPinnedServerId(Context ctx, RouteCategory category, String endpointIdOrNull) {
        SharedPreferences.Editor ed = prefs(ctx).edit();
        if (endpointIdOrNull == null || endpointIdOrNull.isEmpty()) {
            ed.remove(KEY_PIN_PREFIX + category.name());
        } else {
            ed.putString(KEY_PIN_PREFIX + category.name(), endpointIdOrNull);
        }
        ed.apply();
    }

    public static void loadCustomServersInto(Context ctx, DnsServerCatalog catalog) {
        String raw = prefs(ctx).getString(KEY_CUSTOM_SERVERS, null);
        if (raw == null || raw.isEmpty()) return;
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                DnsEndpoint ep = fromJson(o);
                if (ep != null && catalog.findById(ep.id) == null) {
                    catalog.addCustomEndpoint(ep);
                }
            }
        } catch (Exception ignored) {}
    }

    public static DnsEndpoint addCustomServer(
            Context ctx,
            String title,
            String addressInput,
            RouteCategory category
    ) {
        if (addressInput == null) return null;
        String input = addressInput.trim();
        if (input.isEmpty()) return null;

        String dohUrl = null;
        String dotHost = null;
        String displayHost;

        if (input.toLowerCase(Locale.ROOT).startsWith("https://")) {
            dohUrl = input;
            String rest = input.substring("https://".length());
            int slash = rest.indexOf('/');
            displayHost = slash >= 0 ? rest.substring(0, slash) : rest;
            dotHost = displayHost.contains(":") ? null : displayHost;
        } else {
            String cleaned = input.replace("tls://", "").replace("quic://", "");
            int slash = cleaned.indexOf('/');
            if (slash >= 0) cleaned = cleaned.substring(0, slash);
            displayHost = cleaned;
            dotHost = cleaned;
            dohUrl = "https://" + cleaned + "/dns-query";
        }

        String id = "custom_" + System.currentTimeMillis();
        String finalName = (title == null || title.trim().isEmpty()) ? ("Свой • " + displayHost) : title.trim();

        DnsEndpoint ep = new DnsEndpoint(
                id,
                finalName,
                displayHost,
                dotHost,
                dohUrl,
                dotHost != null,
                dohUrl != null,
                new String[0],
                category,
                "Пользовательский DNS-сервер",
                category == RouteCategory.AI_NEURAL,
                1,
                true
        );

        try {
            String existing = prefs(ctx).getString(KEY_CUSTOM_SERVERS, "[]");
            JSONArray arr = new JSONArray(existing);
            JSONObject o = new JSONObject();
            o.put("id", ep.id);
            o.put("name", ep.name);
            o.put("displayHost", ep.displayHost);
            o.put("dotHost", ep.dotHost != null ? ep.dotHost : "");
            o.put("dohUrl", ep.dohUrl != null ? ep.dohUrl : "");
            o.put("category", ep.category.name());
            arr.put(o);
            prefs(ctx).edit().putString(KEY_CUSTOM_SERVERS, arr.toString()).apply();
        } catch (Exception ignored) {}

        return ep;
    }

    private static DnsEndpoint fromJson(JSONObject o) {
        try {
            String id = o.getString("id");
            String name = o.getString("name");
            String displayHost = o.getString("displayHost");
            String dotHost = o.optString("dotHost", "");
            String dohUrl = o.optString("dohUrl", "");
            RouteCategory cat = RouteCategory.valueOf(o.optString("category", RouteCategory.AI_NEURAL.name()));
            return new DnsEndpoint(
                    id,
                    name,
                    displayHost,
                    dotHost.isEmpty() ? null : dotHost,
                    dohUrl.isEmpty() ? null : dohUrl,
                    !dotHost.isEmpty(),
                    !dohUrl.isEmpty(),
                    new String[0],
                    cat,
                    "Пользовательский DNS-сервер",
                    cat == RouteCategory.AI_NEURAL,
                    1,
                    true
            );
        } catch (Exception e) {
            return null;
        }
    }
}
