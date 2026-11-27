package app.spektr.smartdns.dns;

import app.spektr.smartdns.model.DnsEndpoint;
import app.spektr.smartdns.model.RouteCategory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Curated database of 29+ encrypted Smart-DNS & global DNS configurations
 * plus Russian banking/state app bypass list.
 */
public final class DnsServerCatalog {

    private final List<DnsEndpoint> allEndpoints = new ArrayList<>();
    private final Set<String> upstreamHostnames = new HashSet<>();
    private final Map<String, String[]> bootstrapIpTable = new HashMap<>();

    /**
     * Popular Russian banking, government, payment, and everyday apps excluded from VPN TUN
     * so they run directly over the physical carrier/Wi-Fi at 0ms without seeing VPN.
     */
    public static final String[] RU_BYPASS_PACKAGES = new String[]{
            "ru.sberbankmobile",
            "ru.sberbank.sberbankid",
            "com.idamob.tinkoff.android",
            "ru.tinkoff.investing",
            "ru.tbank.android",
            "ru.alfabank.mobile.android",
            "ru.vtb24.mobilebanking.android",
            "ru.raiffeisennews",
            "ru.gazprombank.android.mobilebank.app",
            "ru.sovcombank.halva.v1",
            "ru.rshb.dbo",
            "logo.com.mbanking", // PSB
            "com.openbank",
            "ru.mts.money",
            "ru.yoo.money",
            "ru.nspk.sbpay",
            "ru.nspk.mirpay",
            "ru.rostel", // Gosuslugi
            "ru.gosuslugi.pos",
            "ru.gosuslugi.goskey",
            "com.gnivts.selfemployed", // Moy Nalog
            "ru.nalog.lkfl",
            "ru.mos.app",
            "ru.ozon.app.android",
            "com.wildberries.ru",
            "com.avito.android",
            "ru.yandex.taxi",
            "ru.yandex.yandexmaps",
            "ru.yandex.yandexnavi",
            "ru.beru.android", // Yandex Market
            "com.vkontakte.android",
            "ru.oneme.app", // MAX
            "ru.pochta.android",
            "ru.rzd.pass",
            "com.megafon.mlk",
            "ru.mts.mymts",
            "ru.beeline.services",
            "ru.tele2.mytele2"
    };

    public DnsServerCatalog() {
        loadDefaults();
    }

    private void register(DnsEndpoint ep) {
        allEndpoints.add(ep);
        if (ep.dotHost != null && !ep.dotHost.isEmpty()) {
            String h = ep.dotHost.toLowerCase(Locale.ROOT);
            upstreamHostnames.add(h);
            if (ep.bootstrapIps.length > 0) {
                bootstrapIpTable.put(h, ep.bootstrapIps);
            }
        }
        if (ep.dohUrl != null && ep.dohUrl.startsWith("https://")) {
            String rest = ep.dohUrl.substring("https://".length());
            int slash = rest.indexOf('/');
            String hostPort = slash >= 0 ? rest.substring(0, slash) : rest;
            int colon = hostPort.indexOf(':');
            String host = (colon >= 0 ? hostPort.substring(0, colon) : hostPort).toLowerCase(Locale.ROOT);
            upstreamHostnames.add(host);
            if (ep.bootstrapIps.length > 0 && !bootstrapIpTable.containsKey(host)) {
                bootstrapIpTable.put(host, ep.bootstrapIps);
            }
        }
    }

    private void loadDefaults() {
        // =====================================================================
        // POOL 1: AI_NEURAL (14 Smart-DNS servers for Gemini, ChatGPT, Claude, Grok, Copilot, etc.)
        // =====================================================================
        register(new DnsEndpoint(
                "ai_bezmezhau_sync",
                "Bezmezhau Sync",
                "sync.bezmezhau.com",
                "sync.bezmezhau.com",
                "https://sync.bezmezhau.com/dns-query",
                true, true,
                new String[]{"178.18.158.197", "143.20.64.55"},
                RouteCategory.AI_NEURAL,
                "Флагманский шлюз для Gemini (веб + приложение), ChatGPT, Claude, Grok, Perplexity и Cursor",
                true, 0, false
        ));

        register(new DnsEndpoint(
                "ai_bezmezhau_main",
                "Bezmezhau SmartDNS",
                "dns.bezmezhau.com",
                "dns.bezmezhau.com",
                "https://dns.bezmezhau.com/dns-query",
                true, true,
                new String[]{"143.20.64.55", "31.58.216.201", "91.108.243.78"},
                RouteCategory.AI_NEURAL,
                "Основной европейский кластер Bezmezhau с поддержкой всех ИИ и фильтрацией рекламы",
                true, 1, false
        ));

        register(new DnsEndpoint(
                "ai_geohide_eu",
                "GeoHide EU",
                "eu.geohide.ru",
                "eu.geohide.ru",
                "https://eu.geohide.ru/dns-query",
                true, true,
                new String[]{"37.221.93.128", "5.175.161.3", "45.13.237.213"},
                RouteCategory.AI_NEURAL,
                "Распределённый европейский кластер GeoHide для Gemini, ChatGPT, Claude и Grok",
                true, 2, false
        ));

        register(new DnsEndpoint(
                "ai_magicdns",
                "MagicDNS AI",
                "dns.magicdns.ru",
                "dns.magicdns.ru",
                "https://dns.magicdns.ru/dns-query",
                true, true,
                new String[]{"217.144.190.216", "109.120.187.249"},
                RouteCategory.AI_NEURAL,
                "Специализированный ИИ-шлюз (Gemini, AI Studio, ChatGPT, Claude, Grok)",
                true, 3, false
        ));

        register(new DnsEndpoint(
                "ai_dagami",
                "Dagami SmartDNS",
                "dns.dagami.ru",
                "dns.dagami.ru",
                "https://dns.dagami.ru/dns-query",
                true, true,
                new String[]{"48.102.213.179"},
                RouteCategory.AI_NEURAL,
                "Быстрый Smart-DNS для всех нейросетей и NotebookLM",
                true, 4, false
        ));

        register(new DnsEndpoint(
                "ai_zapret",
                "Zapret DNS",
                "dns.zapret.moe",
                null,
                "https://dns.zapret.moe/dns-query",
                false, true,
                new String[]{"104.21.15.208", "172.67.164.60", "83.217.211.149"},
                RouteCategory.AI_NEURAL,
                "Официальный DoH-резолвер проекта Zapret (92+ зарубежных ИИ и сервисов)",
                true, 5, false
        ));

        register(new DnsEndpoint(
                "ai_geohide_ru",
                "GeoHide RU",
                "geohide.ru",
                "geohide.ru",
                "https://geohide.ru/dns-query",
                true, true,
                new String[]{"159.194.200.33", "37.230.192.51", "193.233.112.88"},
                RouteCategory.AI_NEURAL,
                "Локальный узел GeoHide с минимальным пингом внутри сетей операторов РФ",
                true, 6, false
        ));

        register(new DnsEndpoint(
                "ai_keyoneday",
                "KeyOneDay RU",
                "dns.keyoneday.ru",
                "dns.keyoneday.ru",
                "https://dns.keyoneday.ru/dns-query",
                true, true,
                new String[]{"155.212.210.136", "2.58.127.63"},
                RouteCategory.AI_NEURAL,
                "Российский шлюз для Google Gemini, ChatGPT и Claude",
                true, 7, false
        ));

        register(new DnsEndpoint(
                "ai_malw",
                "MALW DNS",
                "dns.malw.link",
                "dns.malw.link",
                "https://dns.malw.link/dns-query",
                true, true,
                new String[]{"179.254.166.171", "164.5.224.81", "84.21.189.133"},
                RouteCategory.AI_NEURAL,
                "Разблокировка ИИ-сервисов + сетевая защита от рекламы (HTTP/2 + DoT)",
                true, 8, false
        ));

        register(new DnsEndpoint(
                "ai_semqka",
                "Semqka SmartDNS",
                "dns.semqka.xyz",
                "dns.semqka.xyz",
                "https://dns.semqka.xyz/dns-query",
                true, true,
                new String[]{"45.198.0.84"},
                RouteCategory.AI_NEURAL,
                "Публичный Smart-DNS для Gemini, ChatGPT, Claude и Grok",
                true, 9, false
        ));

        register(new DnsEndpoint(
                "ai_commonnet",
                "CommonNet Work",
                "dns.commonnet.work",
                "dns.commonnet.work",
                null,
                true, false,
                new String[]{"80.85.155.164", "80.85.156.84"},
                RouteCategory.AI_NEURAL,
                "Стабильный народный DoT-сервер для нейросетей на Android",
                true, 10, false
        ));

        register(new DnsEndpoint(
                "ai_wlrus",
                "WLrus SmartDNS",
                "dns.wlrus.cfd",
                "dns.wlrus.cfd",
                "https://dns.wlrus.cfd/dns-query",
                true, true,
                new String[]{"138.124.254.134", "95.85.240.254"},
                RouteCategory.AI_NEURAL,
                "Резервный европейский Smart-DNS для обхода геоблока нейросетей",
                true, 11, false
        ));

        register(new DnsEndpoint(
                "ai_dnsai",
                "DNS-AI RU",
                "dns.dns-ai.ru",
                "dns.dns-ai.ru",
                null,
                true, false,
                new String[]{"194.87.196.13", "45.151.102.219"},
                RouteCategory.AI_NEURAL,
                "Специализированный DoT-резолвер для ИИ-платформ",
                true, 12, false
        ));

        register(new DnsEndpoint(
                "ai_comss",
                "Comss.one DNS",
                "dns.comss.one",
                null,
                "https://dns.comss.one/dns-query",
                false, true,
                new String[]{"141.133.183.77", "155.212.172.101", "83.220.169.155"},
                RouteCategory.AI_NEURAL,
                "Резервный PowerDNS-сервер Comss с антирекламой",
                true, 13, false
        ));

        // =====================================================================
        // POOL 2: YOUTUBE_MEDIA (8 Encrypted Uncensored DNS servers for YouTube, Telegram, Discord, Web)
        // =====================================================================
        register(new DnsEndpoint(
                "yt_quad9",
                "Quad9 Swiss",
                "dns.quad9.net",
                "dns.quad9.net",
                "https://dns.quad9.net/dns-query",
                true, true,
                new String[]{"9.9.9.9", "149.112.112.112"},
                RouteCategory.YOUTUBE_MEDIA,
                "Швейцарский крипто-DNS без цензуры и логов — основной поток для YouTube, Telegram и сайтов",
                false, 0, false
        ));

        register(new DnsEndpoint(
                "yt_cloudflare",
                "Cloudflare 1.1.1.1",
                "one.one.one.one",
                "one.one.one.one",
                "https://cloudflare-dns.com/dns-query",
                true, true,
                new String[]{"1.1.1.1", "1.0.0.1"},
                RouteCategory.YOUTUBE_MEDIA,
                "Сверхбыстрый глобальный DoH/DoT с поддержкой ECH и HTTP/3",
                false, 1, false
        ));

        register(new DnsEndpoint(
                "yt_google",
                "Google Public DNS",
                "dns.google",
                "dns.google",
                "https://dns.google/dns-query",
                true, true,
                new String[]{"8.8.8.8", "8.8.4.4"},
                RouteCategory.YOUTUBE_MEDIA,
                "Прямая маршрутизация на ближайшие узлы CDN YouTube (googlevideo.com)",
                false, 2, false
        ));

        register(new DnsEndpoint(
                "yt_controld",
                "Control D Uncensored",
                "uncensored.freedns.controld.com",
                "uncensored.freedns.controld.com",
                "https://freedns.controld.com/uncensored",
                true, true,
                new String[]{"76.76.2.11", "76.76.10.11"},
                RouteCategory.YOUTUBE_MEDIA,
                "Канадский нефильтрующий DNS с высокой устойчивостью в СНГ",
                false, 3, false
        ));

        register(new DnsEndpoint(
                "yt_mullvad",
                "Mullvad Zero-Log",
                "dns.mullvad.net",
                "dns.mullvad.net",
                null,
                true, false,
                new String[]{"194.242.2.2", "194.242.2.3"},
                RouteCategory.YOUTUBE_MEDIA,
                "Шведский приватный DoT-резолвер без хранения логов",
                false, 4, false
        ));

        register(new DnsEndpoint(
                "yt_adguard_unfiltered",
                "AdGuard Unfiltered",
                "unfiltered.adguard-dns.com",
                "unfiltered.adguard-dns.com",
                "https://unfiltered.adguard-dns.com/dns-query",
                true, true,
                new String[]{"94.140.14.140", "94.140.14.141"},
                RouteCategory.YOUTUBE_MEDIA,
                "Чистый нефильтрующий канал AdGuard без цензуры",
                false, 5, false
        ));

        register(new DnsEndpoint(
                "yt_opendns",
                "Cisco OpenDNS",
                "dns.opendns.com",
                "dns.opendns.com",
                "https://doh.opendns.com/dns-query",
                true, true,
                new String[]{"208.67.222.222", "208.67.220.220"},
                RouteCategory.YOUTUBE_MEDIA,
                "Надёжный магистральный DNS от Cisco",
                false, 6, false
        ));

        register(new DnsEndpoint(
                "yt_rethink",
                "RethinkDNS Sky",
                "max.rethinkdns.com",
                "max.rethinkdns.com",
                "https://sky.rethinkdns.com/dns-query",
                true, true,
                new String[]{"137.66.7.89"},
                RouteCategory.YOUTUBE_MEDIA,
                "Облачный распределённый резолвер высокой доступности",
                false, 7, false
        ));

        // =====================================================================
        // POOL 3: GAMING_STREAMING (7 Geo-Unblock DNS servers for Games, Supercell, Roblox, Spotify, Netflix)
        // =====================================================================
        register(new DnsEndpoint(
                "game_zapret",
                "Zapret Media & Spotify",
                "dns.zapret.moe",
                null,
                "https://dns.zapret.moe/dns-query",
                false, true,
                new String[]{"104.21.15.208", "172.67.164.60"},
                RouteCategory.GAMING_STREAMING,
                "Быстрый обход геоблока Spotify и стриминговых платформ",
                true, 0, false
        ));

        register(new DnsEndpoint(
                "game_bezmezhau",
                "Bezmezhau Games & Spotify",
                "sync.bezmezhau.com",
                "sync.bezmezhau.com",
                "https://sync.bezmezhau.com/dns-query",
                true, true,
                new String[]{"178.18.158.197", "31.58.216.201"},
                RouteCategory.GAMING_STREAMING,
                "Прямой доступ к Brawl Stars, Clash Royale, Supercell, Spotify и Netflix",
                true, 1, false
        ));

        register(new DnsEndpoint(
                "game_semqka",
                "Semqka Roblox & Supercell",
                "dns.semqka.xyz",
                "dns.semqka.xyz",
                "https://dns.semqka.xyz/dns-query",
                true, true,
                new String[]{"45.198.0.84"},
                RouteCategory.GAMING_STREAMING,
                "Игровой Smart-DNS для Roblox, Clash Royale, Brawl Stars, Spotify и SoundCloud",
                true, 2, false
        ));

        register(new DnsEndpoint(
                "game_geohide_eu",
                "GeoHide Media EU",
                "eu.geohide.ru",
                "eu.geohide.ru",
                "https://eu.geohide.ru/dns-query",
                true, true,
                new String[]{"37.221.93.128", "5.175.161.3"},
                RouteCategory.GAMING_STREAMING,
                "Европейский прокси-DNS для Spotify и игровых лаунчеров",
                true, 3, false
        ));

        register(new DnsEndpoint(
                "game_malw",
                "MALW Gaming & Media",
                "dns.malw.link",
                "dns.malw.link",
                "https://dns.malw.link/dns-query",
                true, true,
                new String[]{"179.254.166.171", "164.5.224.81"},
                RouteCategory.GAMING_STREAMING,
                "Стриминг и музыкальные сервисы без региональных ограничений",
                true, 4, false
        ));

        register(new DnsEndpoint(
                "game_wlrus",
                "WLrus Media",
                "dns.wlrus.cfd",
                "dns.wlrus.cfd",
                "https://dns.wlrus.cfd/dns-query",
                true, true,
                new String[]{"138.124.254.134", "95.85.240.254"},
                RouteCategory.GAMING_STREAMING,
                "Резервный медиа-шлюз для музыки и игр",
                true, 5, false
        ));

        register(new DnsEndpoint(
                "game_xbox",
                "Xbox DNS RU",
                "xbox-dns.ru",
                "xbox-dns.ru",
                "https://xbox-dns.ru/dns-query",
                true, true,
                new String[]{"176.99.11.77", "80.78.247.254", "111.88.96.56"},
                RouteCategory.GAMING_STREAMING,
                "Игровой резерв для Xbox Live и консольных сервисов (с защитой от 0.0.0.0)",
                true, 6, false
        ));

        // Also register Yandex DoH host in bootstrap table for RU_DIRECT fallback
        upstreamHostnames.add("common.dot.dns.yandex.net");
        bootstrapIpTable.put("common.dot.dns.yandex.net", new String[]{"77.88.8.8", "77.88.8.1"});
    }

    public synchronized void addCustomEndpoint(DnsEndpoint customEp) {
        register(customEp);
    }

    public synchronized List<DnsEndpoint> getAllEndpoints() {
        return Collections.unmodifiableList(new ArrayList<>(allEndpoints));
    }

    public synchronized List<DnsEndpoint> getEndpointsForCategory(RouteCategory category) {
        List<DnsEndpoint> res = new ArrayList<>();
        for (DnsEndpoint ep : allEndpoints) {
            if (ep.category == category) {
                res.add(ep);
            }
        }
        return res;
    }

    public synchronized DnsEndpoint findById(String id) {
        if (id == null) return null;
        for (DnsEndpoint ep : allEndpoints) {
            if (id.equals(ep.id)) return ep;
        }
        return null;
    }

    public synchronized boolean isUpstreamHostname(String domain) {
        if (domain == null) return false;
        return upstreamHostnames.contains(domain.toLowerCase(Locale.ROOT));
    }

    public synchronized String[] getBootstrapIps(String hostname) {
        if (hostname == null) return null;
        return bootstrapIpTable.get(hostname.toLowerCase(Locale.ROOT));
    }
}
