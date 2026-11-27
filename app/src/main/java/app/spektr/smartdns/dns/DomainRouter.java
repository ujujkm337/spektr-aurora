package app.spektr.smartdns.dns;

import app.spektr.smartdns.model.RouteCategory;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * High-speed domain classifier that splits DNS queries in <0.05ms across parallel pools:
 *  - AI_NEURAL (ChatGPT, Gemini, Claude, Grok, Copilot, Perplexity, Midjourney, Cursor, etc.)
 *  - GAMING_STREAMING (Spotify, Brawl Stars, Clash Royale, Roblox, Netflix, Xbox/PS, SoundCloud, etc.)
 *  - RU_DIRECT (.ru, .рф, .su, .by, Russian banks, Gosuslugi, VK, Yandex, Marketplaces)
 *  - YOUTUBE_MEDIA (YouTube, Telegram, Discord, Instagram, X/Twitter, Twitch, TikTok & global web)
 */
public final class DomainRouter {

    private static final Set<String> AI_ROOT_DOMAINS = new HashSet<>(Arrays.asList(
            // OpenAI / ChatGPT / Sora
            "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
            "sora.com", "searchgpt.com",
            // Anthropic / Claude
            "claude.ai", "anthropic.com", "claudeusercontent.com", "claude.com",
            // xAI / Grok
            "grok.com", "x.ai",
            // Google AI standalone domains
            "labs.google", "notebooklm.google", "deepmind.google", "deepmind.com", "idx.dev",
            // Microsoft Copilot / GitHub Copilot
            "copilot.cloud.microsoft", "githubcopilot.com",
            // Perplexity / Poe / Quora AI
            "perplexity.ai", "pplx.ai", "poe.com",
            // Midjourney / Image & Video AI
            "midjourney.com", "niji.journey.com", "runwayml.com", "luma.ai", "lumalabs.ai",
            "pika.art", "klingai.com", "heygen.com", "leonardo.ai", "ideogram.ai",
            "blackforestlabs.ai", "civitai.com", "magnific.ai", "krea.ai",
            // Coding & Agentic AI
            "cursor.com", "cursor.sh", "cursorapi.com", "codeium.com",
            "windsurf.com", "windsurf.ai", "v0.dev", "bolt.new", "lovable.dev",
            "replit.com", "replit.dev", " Devin.ai".trim().toLowerCase(Locale.ROOT),
            "jetbrains.ai", "grazie.ai",
            // Voice & Music AI
            "elevenlabs.io", "suno.com", "suno.ai", "udio.com",
            // Chatbots & LLM APIs
            "character.ai", "c.ai", "mistral.ai", "cohere.com", "meta.ai", "llama.com",
            "groq.com", "openrouter.ai", "together.ai", "fireworks.ai", "replicate.com",
            "fal.ai", "huggingface.co", "hf.co", "deepseek.com", "qwenlm.ai", "chat.qwen.ai",
            // Productivity & Design with Geo-Blocks
            "notion.so", "notion.com", "notion.site", "canva.com", "canva.dev",
            "figma.com", "deepl.com", "grammarly.com", "gamma.app", "miro.com"
    ));

    private static final Set<String> AI_EXACT_OR_SUBDOMAINS = new HashSet<>(Arrays.asList(
            // Google Gemini Web, Android App ("Robin"), AI Studio, NotebookLM, Antigravity, Labs
            "gemini.google.com",
            "bard.google.com",
            "aistudio.google.com",
            "makersuite.google.com",
            "notebooklm.google.com",
            "jules.google.com",
            "idx.google.com",
            "labs.google.com",
            "antigravity.google.com",
            "aitestkitchen.withgoogle.com",
            "opal.withgoogle.com",
            "generativelanguage.googleapis.com",
            "alkalimakersuite-pa.googleapis.com",
            "robinfrontend-pa.googleapis.com",
            "proactivebackend-pa.googleapis.com",
            "bard-frontend-pa.googleapis.com",
            "notebooklm-pa.googleapis.com",
            "aisandbox-pa.googleapis.com",
            "antigravity-pa.googleapis.com",
            "cloudaicompanion.googleapis.com",
            "jules-pa.googleapis.com",
            "stitch.withgoogle.com",
            // Microsoft Copilot / Bing Sydney
            "copilot.microsoft.com",
            "sydney.bing.com",
            "edgeservices.bing.com",
            "designer.microsoft.com",
            "copilot-proxy.githubusercontent.com"
    ));

    private static final Set<String> GAMING_STREAMING_DOMAINS = new HashSet<>(Arrays.asList(
            // Music & Video Streaming with Geo-Blocks
            "spotify.com", "scdn.co", "spotifycdn.com", "pscdn.co", "spoti.fi",
            "soundcloud.com", "sndcdn.com",
            "netflix.com", "nflxvideo.net", "nflxso.net", "nflximg.net", "nflxext.com",
            "deezer.com", "tidal.com", "crunchyroll.com", "dazn.com",
            // Supercell (Brawl Stars, Clash Royale, Clash of Clans, Squad Busters)
            "supercell.com", "supercell.net", "supercell.id", "sc-id.com",
            "brawlstarsgame.com", "brawlstars.com",
            "clashroyaleapp.com", "clashroyale.com",
            "clashofclans.com", "squadbusters.com", "haydaygame.com",
            // Roblox
            "roblox.com", "rbxcdn.com", "robloxlabs.com",
            // Consoles & PC Publishers
            "xbox.com", "xboxlive.com", "gamepass.com",
            "playstation.com", "playstation.net", "sonyentertainmentnetwork.com",
            "riotgames.com", "leagueoflegends.com", "valorant.com", "pvp.net",
            "epicgames.com", "unrealengine.com", "fortnite.com",
            "ea.com", "origin.com", "blizzard.com", "battle.net",
            "minecraft.net", "mojang.com", "pokemongo.com", "nianticlabs.com"
    ));

    private static final Set<String> SUPERCELL_OR_ROBLOX_DOMAINS = new HashSet<>(Arrays.asList(
            "supercell.com", "supercell.net", "supercell.id", "sc-id.com",
            "brawlstarsgame.com", "brawlstars.com",
            "clashroyaleapp.com", "clashroyale.com",
            "clashofclans.com", "squadbusters.com", "haydaygame.com",
            "roblox.com", "rbxcdn.com", "robloxlabs.com"
    ));

    private static final Set<String> RU_DOMESTIC_ROOTS = new HashSet<>(Arrays.asList(
            "yandex.com", "yandex.net", "yastatic.net", "yandexcloud.net",
            "vk.com", "vk.me", "userapi.com", "vkuseraudio.net", "vkuservideo.net",
            "sberbank.com", "tbank.ru", "2gis.com", "kinopoisk.ru", "dzen.ru"
    ));

    private final DnsServerCatalog catalog;

    public DomainRouter(DnsServerCatalog catalog) {
        this.catalog = catalog;
    }

    public RouteCategory classify(String rawDomain) {
        if (rawDomain == null || rawDomain.isEmpty()) {
            return RouteCategory.YOUTUBE_MEDIA;
        }
        String d = rawDomain.toLowerCase(Locale.ROOT);
        while (d.endsWith(".")) {
            d = d.substring(0, d.length() - 1);
        }

        // 1. Protect internal Smart-DNS upstream hostnames from recursive routing
        if (catalog != null && catalog.isUpstreamHostname(d)) {
            return RouteCategory.BOOTSTRAP_INTERNAL;
        }

        // 2. Check exact/subdomain AI overrides first (e.g. gemini.google.com, robinfrontend-pa.googleapis.com)
        if (matchesDomainSet(d, AI_EXACT_OR_SUBDOMAINS) || matchesDomainSet(d, AI_ROOT_DOMAINS)) {
            return RouteCategory.AI_NEURAL;
        }

        // 3. Check Gaming & Streaming Geo-unblock domains
        if (matchesDomainSet(d, GAMING_STREAMING_DOMAINS)) {
            return RouteCategory.GAMING_STREAMING;
        }

        // 4. Check Domestic RU / CIS direct domains (.ru, .рф, .su, .by, VK, Yandex, Banks)
        if (d.endsWith(".ru") || d.endsWith(".xn--p1ai") || d.endsWith(".su")
                || d.endsWith(".by") || d.endsWith(".xn--90ais")
                || matchesDomainSet(d, RU_DOMESTIC_ROOTS)) {
            return RouteCategory.RU_DIRECT;
        }

        // 5. YouTube, Telegram, Discord, Instagram, X/Twitter, WhatsApp & all international web
        // resolve cleanly via encrypted uncensored DNS (Quad9 / Cloudflare / Google / ControlD)
        return RouteCategory.YOUTUBE_MEDIA;
    }

    /**
     * Supercell (Brawl Stars / Clash Royale) and Roblox require Smart-DNS nodes that actively proxy
     * game server subdomains (such as Bezmezhau and Semqka).
     */
    public boolean isSupercellOrRoblox(String rawDomain) {
        if (rawDomain == null) return false;
        String d = rawDomain.toLowerCase(Locale.ROOT);
        return matchesDomainSet(d, SUPERCELL_OR_ROBLOX_DOMAINS);
    }

    /**
     * Friendly label of the detected app/service for the Live Radar UI.
     */
    public String detectServiceLabel(String rawDomain) {
        if (rawDomain == null) return "Веб";
        String d = rawDomain.toLowerCase(Locale.ROOT);
        if (d.contains("gemini") || d.contains("robinfrontend") || d.contains("proactivebackend")
                || d.contains("aistudio") || d.contains("generativelanguage") || d.contains("bard")) {
            return "Gemini AI";
        }
        if (d.contains("notebooklm")) return "NotebookLM";
        if (d.contains("chatgpt") || d.contains("openai") || d.contains("oaistatic") || d.contains("oaiusercontent") || d.contains("sora")) {
            return "ChatGPT";
        }
        if (d.contains("claude") || d.contains("anthropic")) return "Claude AI";
        if (d.contains("grok") || d.endsWith("x.ai")) return "Grok xAI";
        if (d.contains("copilot") || d.contains("sydney.bing")) return "Copilot";
        if (d.contains("perplexity") || d.contains("pplx")) return "Perplexity";
        if (d.contains("cursor") || d.contains("windsurf") || d.contains("codeium")) return "Cursor / Code AI";
        if (d.contains("midjourney") || d.contains("elevenlabs") || d.contains("suno") || d.contains("runway")) return "Creative AI";
        if (d.contains("deepseek")) return "DeepSeek";
        if (d.contains("notion") || d.contains("canva") || d.contains("figma")) return "Notion / Design";
        if (d.contains("youtube") || d.contains("googlevideo") || d.contains("ytimg") || d.contains("youtu.be")) {
            return "YouTube";
        }
        if (d.contains("telegram") || d.endsWith("t.me") || d.contains("telegra.ph") || d.contains("tdesktop")) {
            return "Telegram";
        }
        if (d.contains("discord")) return "Discord";
        if (d.contains("instagram") || d.contains("cdninstagram")) return "Instagram";
        if (d.contains("twitter") || d.endsWith("x.com") || d.contains("twimg")) return "X / Twitter";
        if (d.contains("spotify") || d.contains("scdn.co")) return "Spotify";
        if (d.contains("brawlstars") || d.contains("clashroyale") || d.contains("clashofclans") || d.contains("supercell")) {
            return "Supercell";
        }
        if (d.contains("roblox") || d.contains("rbxcdn")) return "Roblox";
        if (d.contains("netflix") || d.contains("nflx")) return "Netflix";
        if (d.endsWith(".ru") || d.endsWith(".xn--p1ai") || d.contains("yandex") || d.contains("vk.com") || d.contains("sber")) {
            return "Сервис РФ";
        }
        return "Глобальный веб";
    }

    private static boolean matchesDomainSet(String domain, Set<String> set) {
        if (set.contains(domain)) {
            return true;
        }
        int dot = domain.indexOf('.');
        while (dot >= 0 && dot + 1 < domain.length()) {
            String parent = domain.substring(dot + 1);
            if (set.contains(parent)) {
                return true;
            }
            dot = domain.indexOf('.', dot + 1);
        }
        return false;
    }
}
