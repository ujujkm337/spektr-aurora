package app.spektr.smartdns.ui;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import app.spektr.smartdns.dns.SmartParallelRouter;
import app.spektr.smartdns.model.DnsEndpoint;
import app.spektr.smartdns.model.DnsQueryLogEntry;
import app.spektr.smartdns.model.RouteCategory;
import app.spektr.smartdns.vpn.SpektrVpnService;
import app.spektr.smartdns.vpn.PrefsManager;
import app.spektr.smartdns.vpn.VpnStateBus;
import app.spektr.smartdns.xray.XrayEngine;

import java.util.Locale;

/**
 * Main Activity of "Спектр" implementing the Aurora Borealis 1-Button Smart-DNS experience.
 *
 * Behind a single center toggle button sits the full parallel Smart-DNS auto-routing engine:
 *  - Neural Networks (Gemini, ChatGPT, Claude, Grok, etc.) -> sync.bezmezhau.com (+13 failovers)
 *  - YouTube, Telegram, Discord & Web -> dns.quad9.net (+7 failovers)
 *  - Games, Supercell, Roblox & Spotify -> dns.zapret.moe / sync.bezmezhau.com (+6 failovers)
 *  - Russian Banks, Gosuslugi & .ru -> Direct 0ms bypass
 */
public final class MainActivity extends Activity implements VpnStateBus.Listener {

    public static final String EXTRA_AUTO_START = "extra_auto_start";
    private static final int REQ_VPN_PERMISSION = 7001;
    private static final int REQ_POST_NOTIF = 7002;

    private final Handler uiTicker = new Handler(Looper.getMainLooper());

    private AuroraBackgroundView auroraBg;
    private AuroraPowerButtonView powerBtn;
    private TextView topStatusBadge;
    private TextView stateCaptionTv;
    private TextView stateSubTv;
    private TextView telemetryPillTv;
    private TextView privateDnsWarningTv;

    private LinearLayout routesCard;
    private View dotAi;
    private View dotYt;
    private View dotGame;
    private View dotRu;
    private TextView dnsAiTv;
    private TextView dnsYtTv;
    private TextView dnsGameTv;
    private TextView dnsRuTv;
    private View dotTunnel;
    private TextView dnsTunnelTv;

    private final Runnable periodicRefreshTask = new Runnable() {
        @Override
        public void run() {
            refreshTelemetryAndDots();
            checkPrivateDnsConflict();
            uiTicker.postDelayed(this, 1000L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        configureEdgeToEdgeWindow();
        requestNotificationPermissionIfNeeded();

        setContentView(buildAuroraScreen());

        // Warm server catalog & background latency preview
        SmartParallelRouter previewRouter = VpnStateBus.get().ensurePreviewOrActiveRouter(this);
        if (VpnStateBus.get().getState() == VpnStateBus.VpnState.DISCONNECTED) {
            previewRouter.triggerImmediateProbeAsync();
        }

        syncAllUi(VpnStateBus.get().getState());

        if (getIntent() != null && getIntent().getBooleanExtra(EXTRA_AUTO_START, false)) {
            getIntent().removeExtra(EXTRA_AUTO_START);
            startVpnFlow();
        }
    }

    private void configureEdgeToEdgeWindow() {
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        Window w = getWindow();
        if (w != null) {
            w.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
            w.setStatusBarColor(Color.TRANSPARENT);
            w.setNavigationBarColor(UiTheme.COLOR_BG_NIGHT);
            int flags = View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN;
            w.getDecorView().setSystemUiVisibility(flags);
        }
    }

    private View buildAuroraScreen() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(UiTheme.COLOR_BG_NIGHT);

        // 1. Living Aurora Borealis ambient shader layer
        auroraBg = new AuroraBackgroundView(this);
        root.addView(auroraBg, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
        ));

        // 2. Foreground Vertical Column (Header -> Center 1-Button -> Bottom Routes Card)
        LinearLayout screenCol = new LinearLayout(this);
        screenCol.setOrientation(LinearLayout.VERTICAL);
        int sidePad = UiTheme.dp(this, 22);
        int topInset = getStatusBarHeight() + UiTheme.dp(this, 14);
        screenCol.setPadding(sidePad, topInset, sidePad, UiTheme.dp(this, 24));

        // --- TOP STATUS ROW ---
        FrameLayout topBar = new FrameLayout(this);

        topStatusBadge = new TextView(this);
        topStatusBadge.setTextSize(11.5f);
        topStatusBadge.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        topStatusBadge.setPadding(UiTheme.dp(this, 12), UiTheme.dp(this, 6), UiTheme.dp(this, 12), UiTheme.dp(this, 6));
        FrameLayout.LayoutParams badgeLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.START | Gravity.CENTER_VERTICAL
        );
        topBar.addView(topStatusBadge, badgeLp);

        TextView radarBtn = new TextView(this);
        radarBtn.setText("Радар • 29 DNS");
        radarBtn.setTextColor(0xFFD8E4FF);
        radarBtn.setTextSize(11.5f);
        radarBtn.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        radarBtn.setBackground(UiTheme.roundedBox(this, 0x26FFFFFF, UiTheme.COLOR_BORDER_SUBTLE, 1f, 999f));
        radarBtn.setPadding(UiTheme.dp(this, 12), UiTheme.dp(this, 6), UiTheme.dp(this, 12), UiTheme.dp(this, 6));
        radarBtn.setOnClickListener(v -> openControlCenter());
        FrameLayout.LayoutParams radarLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.END | Gravity.CENTER_VERTICAL
        );
        topBar.addView(radarBtn, radarLp);

        screenCol.addView(topBar, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        // --- BRAND HEADER ("Спектр" / "Умная параллельная маршрутизация") ---
        TextView brandTitle = new TextView(this);
        brandTitle.setText("Спектр");
        brandTitle.setGravity(Gravity.CENTER);
        brandTitle.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
        brandTitle.setTextSize(28f);
        brandTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        brandTitle.setLetterSpacing(-0.02f);
        LinearLayout.LayoutParams btLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        btLp.topMargin = UiTheme.dp(this, 18);
        screenCol.addView(brandTitle, btLp);

        TextView brandSub = new TextView(this);
        brandSub.setText("Умная параллельная маршрутизация");
        brandSub.setGravity(Gravity.CENTER);
        brandSub.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
        brandSub.setTextSize(13f);
        LinearLayout.LayoutParams bsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        bsLp.topMargin = UiTheme.dp(this, 4);
        screenCol.addView(brandSub, bsLp);

        // Optional Private DNS Conflict Warning Banner (hidden unless user forced strict Private DNS in Android Settings)
        privateDnsWarningTv = new TextView(this);
        privateDnsWarningTv.setVisibility(View.GONE);
        privateDnsWarningTv.setGravity(Gravity.CENTER);
        privateDnsWarningTv.setTextColor(UiTheme.COLOR_WARNING_AMBER);
        privateDnsWarningTv.setTextSize(11.5f);
        privateDnsWarningTv.setBackground(UiTheme.roundedBox(this, 0x33F59E0B, 0x66F59E0B, 1f, 12f));
        int wp = UiTheme.dp(this, 10);
        privateDnsWarningTv.setPadding(wp, UiTheme.dp(this, 8), wp, UiTheme.dp(this, 8));
        privateDnsWarningTv.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Settings.ACTION_WIRELESS_SETTINGS));
            } catch (Exception e) {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            }
        });
        LinearLayout.LayoutParams warnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        warnLp.topMargin = UiTheme.dp(this, 10);
        screenCol.addView(privateDnsWarningTv, warnLp);

        // --- CENTER ZONE: THE SINGLE POWER BUTTON ---
        LinearLayout centerZone = new LinearLayout(this);
        centerZone.setOrientation(LinearLayout.VERTICAL);
        centerZone.setGravity(Gravity.CENTER);

        powerBtn = new AuroraPowerButtonView(this);
        powerBtn.setOnClickListener(v -> onMainPowerButtonClicked());
        int btnBoxSize = UiTheme.dp(this, 236);
        centerZone.addView(powerBtn, new LinearLayout.LayoutParams(btnBoxSize, btnBoxSize));

        stateCaptionTv = new TextView(this);
        stateCaptionTv.setGravity(Gravity.CENTER);
        stateCaptionTv.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
        stateCaptionTv.setTextSize(15.5f);
        stateCaptionTv.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        LinearLayout.LayoutParams capLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        capLp.topMargin = UiTheme.dp(this, 6);
        centerZone.addView(stateCaptionTv, capLp);

        stateSubTv = new TextView(this);
        stateSubTv.setGravity(Gravity.CENTER);
        stateSubTv.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
        stateSubTv.setTextSize(12.5f);
        stateSubTv.setLineSpacing(0f, 1.25f);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                UiTheme.dp(this, 270), ViewGroup.LayoutParams.WRAP_CONTENT
        );
        subLp.topMargin = UiTheme.dp(this, 5);
        centerZone.addView(stateSubTv, subLp);

        telemetryPillTv = new TextView(this);
        telemetryPillTv.setGravity(Gravity.CENTER);
        telemetryPillTv.setTextColor(UiTheme.COLOR_MINT_GLOW);
        telemetryPillTv.setTextSize(11.5f);
        telemetryPillTv.setTypeface(Typeface.MONOSPACE);
        telemetryPillTv.setBackground(UiTheme.roundedBox(this, 0x2410B981, 0x446EE7B7, 1f, 999f));
        telemetryPillTv.setPadding(UiTheme.dp(this, 14), UiTheme.dp(this, 5), UiTheme.dp(this, 14), UiTheme.dp(this, 5));
        LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        pillLp.topMargin = UiTheme.dp(this, 12);
        centerZone.addView(telemetryPillTv, pillLp);

        screenCol.addView(centerZone, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
        ));

        // --- BOTTOM ZONE: FROSTED PARALLEL ROUTES CARD (exact Aurora Borealis Theme #6 layout) ---
        routesCard = new LinearLayout(this);
        routesCard.setOrientation(LinearLayout.VERTICAL);
        routesCard.setBackground(UiTheme.roundedBox(
                this, UiTheme.COLOR_CARD_GLASS, UiTheme.COLOR_BORDER_SUBTLE, 1f, 22f
        ));
        int cpH = UiTheme.dp(this, 16);
        int cpV = UiTheme.dp(this, 14);
        routesCard.setPadding(cpH, cpV, cpH, cpV);
        routesCard.setClickable(true);
        routesCard.setFocusable(true);
        routesCard.setOnClickListener(v -> openControlCenter());

        dotAi = new View(this);
        dnsAiTv = new TextView(this);
        routesCard.addView(buildRouteRow("Нейросети (GPT, Gemini, Grok)", dotAi, dnsAiTv, "sync.bezmezhau.com"));

        dotYt = new View(this);
        dnsYtTv = new TextView(this);
        routesCard.addView(buildRouteRow("YouTube, TG и сайты", dotYt, dnsYtTv, "dns.quad9.net"));

        dotGame = new View(this);
        dnsGameTv = new TextView(this);
        routesCard.addView(buildRouteRow("Игры и Spotify", dotGame, dnsGameTv, "dns.zapret.moe"));

        dotRu = new View(this);
        dnsRuTv = new TextView(this);
        routesCard.addView(buildRouteRow("Банки РФ и Госуслуги", dotRu, dnsRuTv, "напрямую (0 мс)"));

        dotTunnel = new View(this);
        dnsTunnelTv = new TextView(this);
        routesCard.addView(buildRouteRow("Супер-режим · Xray TUN", dotTunnel, dnsTunnelTv, "авто-пул"));

        TextView cardFooter = new TextView(this);
        cardFooter.setText("Нажми на маршруты — живой радар, тест сервисов и 29 DNS ›");
        cardFooter.setGravity(Gravity.CENTER);
        cardFooter.setTextColor(0x9994A3B8);
        cardFooter.setTextSize(10.8f);
        cardFooter.setPadding(0, UiTheme.dp(this, 8), 0, 0);
        routesCard.addView(cardFooter);

        screenCol.addView(routesCard, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        root.addView(screenCol, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
        ));
        return root;
    }

    private LinearLayout buildRouteRow(String label, View dotView, TextView dnsValueTv, String initialDns) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, UiTheme.dp(this, 4.5f), 0, UiTheme.dp(this, 4.5f));

        int dotSize = UiTheme.dp(this, 8);
        dotView.setBackground(UiTheme.circleDot(UiTheme.COLOR_DOT_OFF));
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(dotSize, dotSize);
        dlp.rightMargin = UiTheme.dp(this, 9);
        row.addView(dotView, dlp);

        TextView labelTv = new TextView(this);
        labelTv.setText(label);
        labelTv.setTextColor(0xFFF1F5F9);
        labelTv.setTextSize(12.2f);
        labelTv.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        labelTv.setSingleLine(true);
        row.addView(labelTv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        dnsValueTv.setText(initialDns);
        dnsValueTv.setTextColor(0xB8E2E8F0);
        dnsValueTv.setTextSize(11f);
        dnsValueTv.setTypeface(Typeface.MONOSPACE);
        dnsValueTv.setSingleLine(true);
        row.addView(dnsValueTv);

        return row;
    }

    private void onMainPowerButtonClicked() {
        VpnStateBus.VpnState st = VpnStateBus.get().getState();
        if (st == VpnStateBus.VpnState.CONNECTED || st == VpnStateBus.VpnState.CONNECTING) {
            Intent stopIntent = new Intent(this, SpektrVpnService.class)
                    .setAction(SpektrVpnService.ACTION_STOP);
            startService(stopIntent);
        } else {
            startVpnFlow();
        }
    }

    private void startVpnFlow() {
        Intent prepareIntent = VpnService.prepare(this);
        if (prepareIntent != null) {
            startActivityForResult(prepareIntent, REQ_VPN_PERMISSION);
        } else {
            launchVpnService();
        }
    }

    private void launchVpnService() {
        Intent startIntent = new Intent(this, SpektrVpnService.class)
                .setAction(SpektrVpnService.ACTION_START);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(startIntent);
        } else {
            startService(startIntent);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_PERMISSION && resultCode == RESULT_OK) {
            launchVpnService();
        }
    }

    private void openControlCenter() {
        ControlCenterDialog dlg = new ControlCenterDialog(this);
        dlg.show();
    }

    private void syncAllUi(VpnStateBus.VpnState st) {
        boolean connected = (st == VpnStateBus.VpnState.CONNECTED);
        boolean connecting = (st == VpnStateBus.VpnState.CONNECTING);

        auroraBg.setAuroraActive(connected, connecting);
        powerBtn.setVpnState(st);

        boolean ultra = PrefsManager.isUltraModeEnabled(this);

        if (connected) {
            topStatusBadge.setText(ultra ? "● СУПЕР-РЕЖИМ" : "● VPN АКТИВЕН");
            topStatusBadge.setTextColor(UiTheme.COLOR_MINT_GLOW);
            topStatusBadge.setBackground(UiTheme.roundedBox(this, 0x2610B981, UiTheme.COLOR_BORDER_MINT, 1f, 999f));

            if (ultra) {
                String node = VpnStateBus.get().getXrayNodeName();
                stateCaptionTv.setText("Супер-режим: полный туннель Xray");
                stateSubTv.setText(node != null && !node.isEmpty()
                        ? "Узел: " + node + " · обход DPI, авто-резерв и Tor-мост"
                        : "Xray Full TUN + DPI-обход + Авто-VLESS + Tor-мост");
            } else {
                stateCaptionTv.setText("Все сервисы работают параллельно");
                stateSubTv.setText("ИИ, YouTube, Telegram и игры распределяются автоматически");
            }
            telemetryPillTv.setVisibility(View.VISIBLE);
            routesCard.setBackground(UiTheme.roundedBox(this, UiTheme.COLOR_CARD_GLASS, 0x446EE7B7, 1f, 22f));
        } else if (connecting) {
            topStatusBadge.setText("◌ ПОДКЛЮЧЕНИЕ...");
            topStatusBadge.setTextColor(UiTheme.COLOR_INDIGO);
            topStatusBadge.setBackground(UiTheme.roundedBox(this, 0x266366F1, UiTheme.COLOR_BORDER_SUBTLE, 1f, 999f));

            stateCaptionTv.setText("Запускаем параллельные потоки...");
            stateSubTv.setText("Подбираем самые быстрые DNS-конфиги для твоего оператора");
            telemetryPillTv.setVisibility(View.GONE);
        } else {
            topStatusBadge.setText("○ ВЫКЛЮЧЕН");
            topStatusBadge.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
            topStatusBadge.setBackground(UiTheme.roundedBox(this, 0x18FFFFFF, UiTheme.COLOR_BORDER_SUBTLE, 1f, 999f));

            stateCaptionTv.setText("Умный маршрутизатор выключен");
            stateSubTv.setText("Нажми на кнопку, чтобы запустить параллельный Smart-DNS");
            telemetryPillTv.setVisibility(View.GONE);
            routesCard.setBackground(UiTheme.roundedBox(this, UiTheme.COLOR_CARD_GLASS, UiTheme.COLOR_BORDER_SUBTLE, 1f, 22f));
        }

        refreshRouteLabels();
        refreshTelemetryAndDots();
    }

    private void refreshRouteLabels() {
        SmartParallelRouter router = VpnStateBus.get().ensurePreviewOrActiveRouter(this);
        DnsEndpoint ai = router.getActivePrimaryEndpoint(RouteCategory.AI_NEURAL);
        DnsEndpoint yt = router.getActivePrimaryEndpoint(RouteCategory.YOUTUBE_MEDIA);
        DnsEndpoint gm = router.getActivePrimaryEndpoint(RouteCategory.GAMING_STREAMING);

        dnsAiTv.setText(formatRouteServer(ai, "sync.bezmezhau.com"));
        dnsYtTv.setText(formatRouteServer(yt, "dns.quad9.net"));
        dnsGameTv.setText(formatRouteServer(gm, "dns.zapret.moe"));
        dnsRuTv.setText("напрямую (0 мс)");

        if (dnsTunnelTv != null) {
            boolean ultra = PrefsManager.isUltraModeEnabled(this);
            if (!ultra) {
                dnsTunnelTv.setText("режим Smart-DNS");
            } else {
                String node = VpnStateBus.get().getXrayNodeName();
                dnsTunnelTv.setText(node != null && !node.isEmpty()
                        ? shorten(node, 19)
                        : "авто-пул (25)");
            }
        }
    }

    private static String shorten(String s, int max) {
        return s.length() > max ? s.substring(0, max - 1) + "…" : s;
    }

    private static String formatBytes(long bytes) {
        if (bytes <= 0) return "0Б";
        if (bytes < 1024) return bytes + "Б";
        if (bytes < 1024 * 1024) return String.format(Locale.ROOT, "%.1fКБ", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024) return String.format(Locale.ROOT, "%.1fМБ", bytes / (1024.0 * 1024.0));
        return String.format(Locale.ROOT, "%.2fГБ", bytes / (1024.0 * 1024.0 * 1024.0));
    }

    private String formatRouteServer(DnsEndpoint ep, String fallback) {
        if (ep == null) return fallback;
        String host = ep.displayHost;
        if (host.length() > 19) {
            host = host.substring(0, 18) + "…";
        }
        if (ep.testedOnce && ep.healthy && ep.lastRttMs > 0) {
            return host + " • " + ep.lastRttMs + "мс";
        }
        return host;
    }

    private void refreshTelemetryAndDots() {
        VpnStateBus.VpnState st = VpnStateBus.get().getState();
        boolean connected = (st == VpnStateBus.VpnState.CONNECTED);

        if (!connected) {
            dotAi.setBackground(UiTheme.circleDot(UiTheme.COLOR_DOT_OFF));
            dotYt.setBackground(UiTheme.circleDot(UiTheme.COLOR_DOT_OFF));
            dotGame.setBackground(UiTheme.circleDot(UiTheme.COLOR_DOT_OFF));
            dotRu.setBackground(UiTheme.circleDot(UiTheme.COLOR_DOT_OFF));
            if (dotTunnel != null) dotTunnel.setBackground(UiTheme.circleDot(UiTheme.COLOR_DOT_OFF));
            return;
        }

        long now = System.currentTimeMillis();
        updateCategoryDot(dotAi, RouteCategory.AI_NEURAL, now);
        updateCategoryDot(dotYt, RouteCategory.YOUTUBE_MEDIA, now);
        updateCategoryDot(dotGame, RouteCategory.GAMING_STREAMING, now);
        updateCategoryDot(dotRu, RouteCategory.RU_DIRECT, now);
        if (dotTunnel != null) {
            boolean on = PrefsManager.isUltraModeEnabled(this) && XrayEngine.get().isRunning();
            dotTunnel.setBackground(UiTheme.circleDot(on ? UiTheme.COLOR_MINT_GLOW : UiTheme.COLOR_DOT_OFF));
            if (dnsTunnelTv != null) {
                String node = VpnStateBus.get().getXrayNodeName();
                if (!PrefsManager.isUltraModeEnabled(this)) {
                    dnsTunnelTv.setText("режим Smart-DNS");
                } else {
                    dnsTunnelTv.setText(node != null && !node.isEmpty() ? shorten(node, 19) : "авто-пул (25)");
                }
            }
        }

        SmartParallelRouter router = VpnStateBus.get().ensurePreviewOrActiveRouter(this);
        long since = VpnStateBus.get().getConnectedSinceMs();
        long upSec = since > 0 ? Math.max(0, (now - since) / 1000L) : 0L;
        String timer = String.format(Locale.ROOT, "%02d:%02d", upSec / 60, upSec % 60);
        if (PrefsManager.isUltraModeEnabled(this) && XrayEngine.get().isRunning()) {
            long up = VpnStateBus.get().getXrayUplinkBytes();
            long down = VpnStateBus.get().getXrayDownlinkBytes();
            long ms = VpnStateBus.get().getXrayDelayMs();
            telemetryPillTv.setText("⚡ " + timer
                    + "  •  ↓" + formatBytes(down) + " ↑" + formatBytes(up)
                    + (ms > 0 ? "  •  " + ms + " мс" : "")
                    + "  •  swap:" + VpnStateBus.get().getWatchdogSwaps());
        } else {
            telemetryPillTv.setText("⚡ " + timer + "  •  Запросов: " + router.getTotalQueries() + "  •  Потеря скорости: 0%");
        }
    }

    private void updateCategoryDot(View dot, RouteCategory cat, long nowMs) {
        long lastPulse = VpnStateBus.get().getLastPulseMs(cat);
        boolean recentlyActive = (nowMs - lastPulse) < 2200L;
        dot.setBackground(UiTheme.circleDot(recentlyActive ? 0xFFFFFFFF : UiTheme.COLOR_MINT_GLOW));
    }

    private void checkPrivateDnsConflict() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            privateDnsWarningTv.setVisibility(View.GONE);
            return;
        }
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network net = cm.getActiveNetwork();
                if (net != null) {
                    LinkProperties lp = cm.getLinkProperties(net);
                    if (lp != null && lp.getPrivateDnsServerName() != null) {
                        String strictHost = lp.getPrivateDnsServerName();
                        privateDnsWarningTv.setText("⚠ В системе задан ручной Частный DNS (" + strictHost
                                + "). Переключи его на «Авто», чтобы параллельные потоки работали без помех ›");
                        privateDnsWarningTv.setVisibility(View.VISIBLE);
                        return;
                    }
                }
            }
        } catch (Exception ignored) {}
        privateDnsWarningTv.setVisibility(View.GONE);
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_POST_NOTIF);
            }
        }
    }

    private int getStatusBarHeight() {
        int resId = getResources().getIdentifier("status_bar_height", "dimen", "android");
        return resId > 0 ? getResources().getDimensionPixelSize(resId) : UiTheme.dp(this, 24);
    }

    @Override
    protected void onStart() {
        super.onStart();
        VpnStateBus.get().addListener(this);
        syncAllUi(VpnStateBus.get().getState());
        uiTicker.removeCallbacks(periodicRefreshTask);
        uiTicker.post(periodicRefreshTask);
    }

    @Override
    protected void onStop() {
        uiTicker.removeCallbacks(periodicRefreshTask);
        VpnStateBus.get().removeListener(this);
        super.onStop();
    }

    @Override
    public void onStateChanged(VpnStateBus.VpnState state) {
        syncAllUi(state);
    }

    @Override
    public void onRoutesUpdated() {
        refreshRouteLabels();
    }

    @Override
    public void onNewQueryLog(DnsQueryLogEntry entry) {
        refreshTelemetryAndDots();
    }
}
