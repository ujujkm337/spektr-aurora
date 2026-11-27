package app.spektr.smartdns.model;

public enum RouteCategory {
    AI_NEURAL(
            "Нейросети (GPT, Gemini, Grok)",
            "ИИ • Smart-DNS",
            0xFF34D399
    ),
    YOUTUBE_MEDIA(
            "YouTube, TG и сайты",
            "Медиа • Шифр-DNS",
            0xFF818CF8
    ),
    GAMING_STREAMING(
            "Игры и Spotify",
            "Игры • Гео-DNS",
            0xFFF472B6
    ),
    RU_DIRECT(
            "Банки РФ и Госуслуги",
            "Прямой • 0 мс",
            0xFF38BDF8
    ),
    BOOTSTRAP_INTERNAL(
            "Системный Bootstrap",
            "Bootstrap",
            0xFF94A3B8
    );

    public final String routeTitle;
    public final String shortBadge;
    public final int badgeColor;

    RouteCategory(String routeTitle, String shortBadge, int badgeColor) {
        this.routeTitle = routeTitle;
        this.shortBadge = shortBadge;
        this.badgeColor = badgeColor;
    }
}
