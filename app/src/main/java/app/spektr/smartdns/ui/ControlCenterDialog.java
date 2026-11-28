package app.spektr.smartdns.ui;

import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProviderInfo;
import android.app.StatusBarManager;
import android.content.ComponentName;
import android.text.InputType;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import app.spektr.smartdns.dns.DnsServerCatalog;
import app.spektr.smartdns.dns.SmartParallelRouter;
import app.spektr.smartdns.model.DnsEndpoint;
import app.spektr.smartdns.model.DnsQueryLogEntry;
import app.spektr.smartdns.model.RouteCategory;
import app.spektr.smartdns.vpn.PrefsManager;
import app.spektr.smartdns.vpn.SpektrVpnService;
import app.spektr.smartdns.vpn.VpnStateBus;
import app.spektr.smartdns.xray.SeedVlessCatalog;
import app.spektr.smartdns.xray.VlessNode;
import app.spektr.smartdns.xray.XrayEngine;
import app.spektr.smartdns.xray.XrayTunnelDiagnostics;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Interactive Aurora Borealis bottom drawer opened by tapping the routes card:
 *  - Tab 0: Live DNS Radar + 1-Click Service Verification ("Проверить все сервисы")
 *  - Tab 1: Full 29+ Smart-DNS Server Pool (Auto mode, live ping, proxy badge, pin or +Custom DNS)
 *  - Tab 2: Russian Banking & Gosuslugi Split-Bypass control
 */
public final class ControlCenterDialog extends Dialog implements VpnStateBus.Listener {

    private final Context ctx;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final SimpleDateFormat timeFmt = new SimpleDateFormat("HH:mm:ss", Locale.ROOT);

    private int activeTab = 0;
    private TextView tabBtn0;
    private TextView tabBtn1;
    private TextView tabBtn2;
    private TextView tabBtn3;
    private LinearLayout contentContainer;
    private LinearLayout liveLogsBox;
    private LinearLayout diagResultsBox;
    private TextView diagBtn;
    private boolean runningDiag = false;

    public ControlCenterDialog(Context context) {
        super(context);
        this.ctx = context;
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        buildSheetUi();
    }

    private void buildSheetUi() {
        LinearLayout root = new LinearLayout(ctx);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackground(UiTheme.topRoundedSheet(ctx, UiTheme.COLOR_CARD_SOLID, UiTheme.COLOR_BORDER_SUBTLE, 28f));
        int padH = UiTheme.dp(ctx, 18);
        root.setPadding(padH, UiTheme.dp(ctx, 12), padH, UiTheme.dp(ctx, 20));

        // Drag handle pill
        View handle = new View(ctx);
        handle.setBackground(UiTheme.roundedBox(ctx, 0x44FFFFFF, 0, 0, 4f));
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(UiTheme.dp(ctx, 42), UiTheme.dp(ctx, 4));
        hlp.gravity = Gravity.CENTER_HORIZONTAL;
        hlp.bottomMargin = UiTheme.dp(ctx, 14);
        root.addView(handle, hlp);

        // Header row with title + close button
        LinearLayout header = new LinearLayout(ctx);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(ctx);
        title.setText("Центр маршрутизации Спектр");
        title.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
        title.setTextSize(17.5f);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        header.addView(title, tlp);

        TextView closeBtn = new TextView(ctx);
        closeBtn.setText("Закрыть");
        closeBtn.setTextColor(UiTheme.COLOR_INDIGO);
        closeBtn.setTextSize(13.5f);
        closeBtn.setTypeface(Typeface.DEFAULT_BOLD);
        closeBtn.setPadding(UiTheme.dp(ctx, 12), UiTheme.dp(ctx, 6), UiTheme.dp(ctx, 6), UiTheme.dp(ctx, 6));
        closeBtn.setOnClickListener(v -> dismiss());
        header.addView(closeBtn);

        root.addView(header, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        // 3-Tab Segmented Switcher
        LinearLayout tabsRow = new LinearLayout(ctx);
        tabsRow.setOrientation(LinearLayout.HORIZONTAL);
        tabsRow.setBackground(UiTheme.roundedBox(ctx, 0xFF060B19, UiTheme.COLOR_BORDER_SUBTLE, 1f, 14f));
        int tp = UiTheme.dp(ctx, 4);
        tabsRow.setPadding(tp, tp, tp, tp);
        LinearLayout.LayoutParams tabsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        tabsLp.topMargin = UiTheme.dp(ctx, 14);
        tabsLp.bottomMargin = UiTheme.dp(ctx, 12);

        tabBtn0 = makeTabButton("Радар", 0);
        tabBtn1 = makeTabButton("База DNS", 1);
        tabBtn2 = makeTabButton("Прямой РФ", 2);
        tabBtn3 = makeTabButton("Супер-режим", 3);
        tabsRow.addView(tabBtn0, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        tabsRow.addView(tabBtn1, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        tabsRow.addView(tabBtn2, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        tabsRow.addView(tabBtn3, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(tabsRow, tabsLp);

        // Scrollable body
        ScrollView scroll = new ScrollView(ctx);
        scroll.setVerticalScrollBarEnabled(false);
        contentContainer = new LinearLayout(ctx);
        contentContainer.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(contentContainer, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        int screenH = ctx.getResources().getDisplayMetrics().heightPixels;
        LinearLayout.LayoutParams scrollLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, (int) (screenH * 0.66f)
        );
        root.addView(scroll, scrollLp);

        setContentView(root);
        Window w = getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            w.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            w.setGravity(Gravity.BOTTOM);
            w.clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
            w.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
            w.setDimAmount(0.58f);
        }

        switchTab(0);
    }

    private TextView makeTabButton(String label, int idx) {
        TextView tv = new TextView(ctx);
        tv.setText(label);
        tv.setGravity(Gravity.CENTER);
        tv.setTextSize(11.2f);
        tv.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        tv.setPadding(UiTheme.dp(ctx, 3), UiTheme.dp(ctx, 9), UiTheme.dp(ctx, 3), UiTheme.dp(ctx, 9));
        tv.setOnClickListener(v -> switchTab(idx));
        return tv;
    }

    private void switchTab(int idx) {
        this.activeTab = idx;
        styleTab(tabBtn0, idx == 0);
        styleTab(tabBtn1, idx == 1);
        styleTab(tabBtn2, idx == 2);
        styleTab(tabBtn3, idx == 3);
        renderCurrentTab();
    }

    private void styleTab(TextView tv, boolean selected) {
        if (selected) {
            tv.setBackground(UiTheme.roundedBox(ctx, 0x386366F1, UiTheme.COLOR_BORDER_MINT, 1f, 10f));
            tv.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
        } else {
            tv.setBackground(null);
            tv.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
        }
    }

    private void renderCurrentTab() {
        contentContainer.removeAllViews();
        if (activeTab == 0) {
            renderRadarAndTestTab();
        } else if (activeTab == 1) {
            renderServersTab();
        } else if (activeTab == 2) {
            renderRuBypassTab();
        } else {
            renderSuperModeTab();
        }
    }

    // =========================================================================
    // TAB 0: LIVE RADAR & 1-CLICK DIAGNOSTICS
    // =========================================================================
    private void renderRadarAndTestTab() {
        SmartParallelRouter router = VpnStateBus.get().ensurePreviewOrActiveRouter(ctx);

        // Summary counters card
        LinearLayout statsCard = new LinearLayout(ctx);
        statsCard.setOrientation(LinearLayout.HORIZONTAL);
        statsCard.setBackground(UiTheme.roundedBox(ctx, 0xFF0F172A, UiTheme.COLOR_BORDER_SUBTLE, 1f, 16f));
        int p = UiTheme.dp(ctx, 12);
        statsCard.setPadding(p, p, p, p);

        statsCard.addView(makeStatCell("Всего", String.valueOf(router.getTotalQueries()), UiTheme.COLOR_MINT_GLOW),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statsCard.addView(makeStatCell("ИИ потоки", String.valueOf(router.getAiQueries()), 0xFF34D399),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statsCard.addView(makeStatCell("YouTube/Веб", String.valueOf(router.getYtQueries()), UiTheme.COLOR_INDIGO),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statsCard.addView(makeStatCell("Игры/Медиа", String.valueOf(router.getGameQueries()), 0xFFF472B6),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        contentContainer.addView(statsCard);

        // 1-Click Live Service Diagnostic Button
        diagBtn = new TextView(ctx);
        diagBtn.setText(runningDiag ? "Идёт живая проверка сервисов..." : "⚡ Проверить сервисы через Xray / Smart-DNS");
        diagBtn.setGravity(Gravity.CENTER);
        diagBtn.setTextColor(0xFFFFFFFF);
        diagBtn.setTextSize(13.5f);
        diagBtn.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        diagBtn.setBackground(UiTheme.roundedBox(ctx, 0x4410B981, UiTheme.COLOR_MINT_GLOW, 1.2f, 14f));
        diagBtn.setPadding(p, UiTheme.dp(ctx, 12), p, UiTheme.dp(ctx, 12));
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        btnLp.topMargin = UiTheme.dp(ctx, 12);
        diagBtn.setOnClickListener(v -> runServiceDiagnostics(router));
        contentContainer.addView(diagBtn, btnLp);

        diagResultsBox = new LinearLayout(ctx);
        diagResultsBox.setOrientation(LinearLayout.VERTICAL);
        contentContainer.addView(diagResultsBox);

        // Live Query Feed Header
        TextView feedTitle = new TextView(ctx);
        feedTitle.setText("ЖИВОЙ ПОТОК DNS-ЗАПРОСОВ");
        feedTitle.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
        feedTitle.setTextSize(11.5f);
        feedTitle.setTypeface(Typeface.DEFAULT_BOLD);
        feedTitle.setPadding(0, UiTheme.dp(ctx, 16), 0, UiTheme.dp(ctx, 8));
        contentContainer.addView(feedTitle);

        liveLogsBox = new LinearLayout(ctx);
        liveLogsBox.setOrientation(LinearLayout.VERTICAL);
        contentContainer.addView(liveLogsBox);
        refreshLiveLogsList();
    }

    private LinearLayout makeStatCell(String label, String value, int valueColor) {
        LinearLayout col = new LinearLayout(ctx);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setGravity(Gravity.CENTER);

        TextView vTv = new TextView(ctx);
        vTv.setText(value);
        vTv.setTextColor(valueColor);
        vTv.setTextSize(16.5f);
        vTv.setTypeface(Typeface.DEFAULT_BOLD);
        col.addView(vTv);

        TextView lTv = new TextView(ctx);
        lTv.setText(label);
        lTv.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
        lTv.setTextSize(10.5f);
        col.addView(lTv);
        return col;
    }

    private static final class DiagnosticLine {
        final boolean ok;
        final String service;
        final String detail;
        DiagnosticLine(boolean ok, String service, String detail) {
            this.ok = ok;
            this.service = service;
            this.detail = detail;
        }
    }

    /**
     * If Xray is running, probe through its real local SOCKS inbound. Otherwise
     * keep the Smart-DNS DNS-resolution check, and label it honestly as DNS-only.
     */
    private void runServiceDiagnostics(SmartParallelRouter router) {
        if (runningDiag) return;
        final boolean xrayMode = XrayEngine.get().isRunning();
        runningDiag = true;
        if (diagBtn != null) {
            diagBtn.setText(xrayMode
                    ? "⏳ Проверяем через активный Xray-туннель..."
                    : "⏳ Проверяем DNS-маршруты Smart-DNS...");
        }
        if (diagResultsBox != null) diagResultsBox.removeAllViews();

        new Thread(() -> {
            List<DiagnosticLine> results = new ArrayList<DiagnosticLine>();
            String modeNote;
            if (xrayMode) {
                VlessNode active = XrayEngine.get().getActiveNode();
                modeNote = "Super-mode: Xray SOCKS bridge (тот же DNS/таблица маршрутов/пулы узлов), не трафик приложения через Android TUN. "
                        + "Telegram = только TCP к DC/443 (без MTProto/входа); YouTube API/CDN = TLS-проверки (без видео/QUIC)."
                        + (active != null ? " Узел ядра: " + active.displayName() + "." : "");
                try {
                    for (XrayTunnelDiagnostics.Result r : XrayTunnelDiagnostics.run()) {
                        String service = r.service + " (" + r.host + ")";
                        String detail = (r.httpStatus > 0 ? "HTTP " + r.httpStatus + " · " : "")
                                + r.elapsedMs + " мс · " + r.detail;
                        results.add(new DiagnosticLine(r.ok, service, detail));
                    }
                } catch (Throwable t) {
                    results.add(new DiagnosticLine(false, "Xray diagnostics", t.getClass().getSimpleName()
                            + (t.getMessage() != null ? ": " + t.getMessage() : "")));
                }
            } else {
                modeNote = "Smart-DNS: проверяется только ответ DNS-сервера, не HTTPS и не работа приложений. "
                        + "С включённым Super-mode эта кнопка проверяет TCP/TLS через Xray SOCKS.";
                try {
                    SmartParallelRouter active = router != null ? router
                            : VpnStateBus.get().ensurePreviewOrActiveRouter(ctx);
                    if (active == null) {
                        results.add(new DiagnosticLine(false, "Smart-DNS", "маршрутизатор не создан"));
                    } else {
                        for (SmartParallelRouter.ServiceCheckResult r : active.runFullServiceDiagnostics()) {
                            results.add(new DiagnosticLine(r.ok, r.serviceName,
                                    r.viaServer + " • " + r.latencyMs + " мс"));
                        }
                    }
                } catch (Throwable t) {
                    results.add(new DiagnosticLine(false, "Smart-DNS diagnostics", t.getClass().getSimpleName()
                            + (t.getMessage() != null ? ": " + t.getMessage() : "")));
                }
            }
            final String finalModeNote = modeNote;

            StringBuilder report = new StringBuilder("СПЕКТР ДИАГНОСТИКА\n");
            report.append(new SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(new Date()))
                    .append(" • ").append(finalModeNote).append('\n');
            for (DiagnosticLine r : results) {
                report.append(r.ok ? "OK  " : "FAIL  ")
                        .append(r.service).append(" — ").append(r.detail).append('\n');
            }
            final String reportText = report.toString();

            mainHandler.post(() -> {
                runningDiag = false;
                if (diagBtn != null) diagBtn.setText("⚡ Повторить живую проверку сервисов");
                if (diagResultsBox == null || activeTab != 0) return;
                diagResultsBox.removeAllViews();

                TextView note = new TextView(ctx);
                note.setText(finalModeNote);
                note.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
                note.setTextSize(11.5f);
                note.setPadding(UiTheme.dp(ctx, 2), UiTheme.dp(ctx, 4), UiTheme.dp(ctx, 2), UiTheme.dp(ctx, 4));
                diagResultsBox.addView(note);

                for (DiagnosticLine r : results) {
                    LinearLayout row = new LinearLayout(ctx);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setBackground(UiTheme.roundedBox(ctx, 0xFF0D1528, UiTheme.COLOR_BORDER_SUBTLE, 1f, 11f));
                    int rp = UiTheme.dp(ctx, 10);
                    row.setPadding(rp, UiTheme.dp(ctx, 8), rp, UiTheme.dp(ctx, 8));
                    LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    );
                    rlp.topMargin = UiTheme.dp(ctx, 6);

                    TextView left = new TextView(ctx);
                    left.setText((r.ok ? "✓ " : "✕ ") + r.service);
                    left.setTextColor(r.ok ? UiTheme.COLOR_MINT_GLOW : 0xFFF87171);
                    left.setTextSize(12.5f);
                    left.setTypeface(Typeface.DEFAULT_BOLD);
                    row.addView(left, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                    TextView right = new TextView(ctx);
                    right.setText(r.detail);
                    right.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
                    right.setTextSize(10.5f);
                    right.setTypeface(Typeface.MONOSPACE);
                    right.setMaxWidth(UiTheme.dp(ctx, 190));
                    right.setMaxLines(2);
                    right.setEllipsize(TextUtils.TruncateAt.END);
                    row.addView(right);
                    diagResultsBox.addView(row, rlp);
                }

                TextView copy = new TextView(ctx);
                copy.setText("Копировать диагностику");
                copy.setTextColor(UiTheme.COLOR_INDIGO);
                copy.setTextSize(12f);
                copy.setTypeface(Typeface.DEFAULT_BOLD);
                copy.setGravity(Gravity.CENTER);
                copy.setPadding(0, UiTheme.dp(ctx, 12), 0, UiTheme.dp(ctx, 4));
                copy.setOnClickListener(v -> {
                    ClipboardManager cm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("Spektr diagnostics", reportText));
                        Toast.makeText(ctx, "Отчёт скопирован — вставь его в чат", Toast.LENGTH_SHORT).show();
                    }
                });
                diagResultsBox.addView(copy);
            });
        }, "spektr-ui-diag").start();
    }

    private void refreshLiveLogsList() {
        if (liveLogsBox == null || activeTab != 0) return;
        liveLogsBox.removeAllViews();
        List<DnsQueryLogEntry> logs = VpnStateBus.get().getRecentLogsSnapshot();
        if (logs.isEmpty()) {
            TextView empty = new TextView(ctx);
            empty.setText("Включи кнопку на главном экране и открой любое приложение (Gemini, ChatGPT, YouTube, Telegram, Spotify) — здесь в реальном времени появится маршрут каждого запроса.");
            empty.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
            empty.setTextSize(12.5f);
            empty.setPadding(0, UiTheme.dp(ctx, 6), 0, UiTheme.dp(ctx, 10));
            liveLogsBox.addView(empty);
            return;
        }

        int count = Math.min(45, logs.size());
        for (int i = 0; i < count; i++) {
            DnsQueryLogEntry e = logs.get(i);
            LinearLayout card = new LinearLayout(ctx);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setBackground(UiTheme.roundedBox(ctx, 0xFF0D1426, 0x1AFFFFFF, 1f, 12f));
            int cp = UiTheme.dp(ctx, 10);
            card.setPadding(cp, UiTheme.dp(ctx, 8), cp, UiTheme.dp(ctx, 8));
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            );
            clp.bottomMargin = UiTheme.dp(ctx, 6);

            LinearLayout top = new LinearLayout(ctx);
            top.setOrientation(LinearLayout.HORIZONTAL);
            top.setGravity(Gravity.CENTER_VERTICAL);

            TextView dom = new TextView(ctx);
            dom.setText(e.domain);
            dom.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
            dom.setTextSize(12.5f);
            dom.setTypeface(Typeface.DEFAULT_BOLD);
            dom.setSingleLine(true);
            dom.setEllipsize(TextUtils.TruncateAt.END);
            top.addView(dom, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            TextView badge = new TextView(ctx);
            badge.setText(e.category.shortBadge);
            badge.setTextColor(e.category.badgeColor);
            badge.setTextSize(10.5f);
            badge.setTypeface(Typeface.DEFAULT_BOLD);
            top.addView(badge);

            card.addView(top);

            TextView sub = new TextView(ctx);
            String latencyTxt = e.cached ? "кэш <1 мс" : (e.latencyMs + " мс");
            sub.setText(timeFmt.format(new Date(e.timestampMs))
                    + "  →  " + e.serverHost + " (" + e.protocol + " • " + latencyTxt + ")  [" + e.resolvedSummary + "]");
            sub.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
            sub.setTextSize(11f);
            sub.setTypeface(Typeface.MONOSPACE);
            card.addView(sub);

            liveLogsBox.addView(card, clp);
        }
    }

    // =========================================================================
    // TAB 1: SERVER POOL & AUTO/MANUAL CONFIG SELECTOR + CUSTOM SERVER
    // =========================================================================
    private void renderServersTab() {
        DnsServerCatalog catalog = VpnStateBus.get().ensureCatalog(ctx);
        SmartParallelRouter router = VpnStateBus.get().ensurePreviewOrActiveRouter(ctx);

        // Top action row: Re-ping all + Add Custom DNS
        LinearLayout actions = new LinearLayout(ctx);
        actions.setOrientation(LinearLayout.HORIZONTAL);

        TextView pingBtn = new TextView(ctx);
        pingBtn.setText(router.isProbingNow() ? "⏳ Проверка..." : "🔄 Обновить пинг всех");
        pingBtn.setGravity(Gravity.CENTER);
        pingBtn.setTextColor(UiTheme.COLOR_MINT_GLOW);
        pingBtn.setTextSize(12.5f);
        pingBtn.setTypeface(Typeface.DEFAULT_BOLD);
        pingBtn.setBackground(UiTheme.roundedBox(ctx, 0x2610B981, UiTheme.COLOR_BORDER_MINT, 1f, 12f));
        pingBtn.setPadding(UiTheme.dp(ctx, 10), UiTheme.dp(ctx, 10), UiTheme.dp(ctx, 10), UiTheme.dp(ctx, 10));
        pingBtn.setOnClickListener(v -> {
            router.triggerImmediateProbeAsync();
            Toast.makeText(ctx, "Запущена параллельная проверка 29+ серверов...", Toast.LENGTH_SHORT).show();
            renderServersTab();
        });
        LinearLayout.LayoutParams p1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        p1.rightMargin = UiTheme.dp(ctx, 8);
        actions.addView(pingBtn, p1);

        TextView addBtn = new TextView(ctx);
        addBtn.setText("＋ Свой DNS");
        addBtn.setGravity(Gravity.CENTER);
        addBtn.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
        addBtn.setTextSize(12.5f);
        addBtn.setTypeface(Typeface.DEFAULT_BOLD);
        addBtn.setBackground(UiTheme.roundedBox(ctx, 0x336366F1, UiTheme.COLOR_BORDER_SUBTLE, 1f, 12f));
        addBtn.setPadding(UiTheme.dp(ctx, 10), UiTheme.dp(ctx, 10), UiTheme.dp(ctx, 10), UiTheme.dp(ctx, 10));
        addBtn.setOnClickListener(v -> showAddCustomDnsDialog(catalog, router));
        actions.addView(addBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.72f));

        contentContainer.addView(actions);

        renderCategoryPoolSection(router, RouteCategory.AI_NEURAL,
                "1. НЕЙРОСЕТИ И ИИ (Gemini, ChatGPT, Claude, Grok, Perplexity)");
        renderCategoryPoolSection(router, RouteCategory.YOUTUBE_MEDIA,
                "2. YOUTUBE, TELEGRAM, DISCORD И САЙТЫ");
        renderCategoryPoolSection(router, RouteCategory.GAMING_STREAMING,
                "3. ИГРЫ, SUPERCELL, ROBLOX, SPOTIFY И СТРИМИНГ");
    }

    private void renderCategoryPoolSection(SmartParallelRouter router, RouteCategory category, String heading) {
        TextView h = new TextView(ctx);
        h.setText(heading);
        h.setTextColor(category.badgeColor);
        h.setTextSize(11.5f);
        h.setTypeface(Typeface.DEFAULT_BOLD);
        h.setPadding(0, UiTheme.dp(ctx, 16), 0, UiTheme.dp(ctx, 8));
        contentContainer.addView(h);

        String pinnedId = router.getPinnedServerId(category);
        DnsEndpoint activePrimary = router.getActivePrimaryEndpoint(category);

        // "Умный Автовыбор" card
        LinearLayout autoRow = new LinearLayout(ctx);
        autoRow.setOrientation(LinearLayout.HORIZONTAL);
        autoRow.setGravity(Gravity.CENTER_VERTICAL);
        boolean isAuto = (pinnedId == null || pinnedId.isEmpty());
        autoRow.setBackground(UiTheme.roundedBox(
                ctx,
                isAuto ? 0x2E10B981 : 0xFF0D1426,
                isAuto ? UiTheme.COLOR_MINT_GLOW : UiTheme.COLOR_BORDER_SUBTLE,
                isAuto ? 1.3f : 1f,
                13f
        ));
        int rp = UiTheme.dp(ctx, 12);
        autoRow.setPadding(rp, UiTheme.dp(ctx, 10), rp, UiTheme.dp(ctx, 10));
        LinearLayout.LayoutParams autoLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        autoLp.bottomMargin = UiTheme.dp(ctx, 6);

        TextView autoTxt = new TextView(ctx);
        autoTxt.setText(isAuto
                ? "✨ Автовыбор лучшего конфига (Рекомендуется)"
                : "Включить Автовыбор лучшего конфига");
        autoTxt.setTextColor(isAuto ? UiTheme.COLOR_MINT_GLOW : UiTheme.COLOR_TEXT_PRIMARY);
        autoTxt.setTextSize(12.5f);
        autoTxt.setTypeface(Typeface.DEFAULT_BOLD);
        autoRow.addView(autoTxt, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        autoRow.setOnClickListener(v -> {
            PrefsManager.setPinnedServerId(ctx, category, null);
            router.setPinnedServer(category, null);
            renderServersTab();
        });
        contentContainer.addView(autoRow, autoLp);

        List<DnsEndpoint> list = router.getRankedCandidates(category, null);
        for (DnsEndpoint ep : list) {
            boolean isCurrentActive = (activePrimary != null && activePrimary.id.equals(ep.id));
            boolean isPinned = (pinnedId != null && pinnedId.equals(ep.id));

            LinearLayout card = new LinearLayout(ctx);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setBackground(UiTheme.roundedBox(
                    ctx,
                    isCurrentActive ? 0x266366F1 : 0xFF0C1324,
                    isCurrentActive ? 0x88818CF8 : 0x1AFFFFFF,
                    1f,
                    13f
            ));
            card.setPadding(rp, UiTheme.dp(ctx, 9), rp, UiTheme.dp(ctx, 9));
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            );
            clp.bottomMargin = UiTheme.dp(ctx, 6);

            LinearLayout top = new LinearLayout(ctx);
            top.setOrientation(LinearLayout.HORIZONTAL);
            top.setGravity(Gravity.CENTER_VERTICAL);

            TextView nameTv = new TextView(ctx);
            String prefix = isPinned ? "📌 " : (isCurrentActive ? "● " : "");
            nameTv.setText(prefix + ep.name + "  (" + ep.displayHost + ")");
            nameTv.setTextColor(isCurrentActive ? UiTheme.COLOR_TEXT_PRIMARY : 0xFFE2E8F0);
            nameTv.setTextSize(12.5f);
            nameTv.setTypeface(Typeface.DEFAULT_BOLD);
            top.addView(nameTv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            TextView pingBadge = new TextView(ctx);
            String statusStr;
            int statusColor;
            if (!ep.testedOnce) {
                statusStr = "готов";
                statusColor = UiTheme.COLOR_TEXT_SECONDARY;
            } else if (!ep.healthy) {
                statusStr = "недоступен";
                statusColor = 0xFFF87171;
            } else {
                statusStr = ep.lastRttMs + " мс • " + ep.activeProtocol;
                statusColor = UiTheme.COLOR_MINT_GLOW;
            }
            pingBadge.setText(statusStr);
            pingBadge.setTextColor(statusColor);
            pingBadge.setTextSize(11f);
            pingBadge.setTypeface(Typeface.MONOSPACE);
            top.addView(pingBadge);

            card.addView(top);

            TextView descTv = new TextView(ctx);
            descTv.setText(ep.description);
            descTv.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
            descTv.setTextSize(11f);
            descTv.setPadding(0, UiTheme.dp(ctx, 3), 0, 0);
            card.addView(descTv);

            card.setOnClickListener(v -> {
                PrefsManager.setPinnedServerId(ctx, category, ep.id);
                router.setPinnedServer(category, ep.id);
                Toast.makeText(ctx, "Закреплён: " + ep.displayHost, Toast.LENGTH_SHORT).show();
                renderServersTab();
            });

            contentContainer.addView(card, clp);
        }
    }

    private void showAddCustomDnsDialog(DnsServerCatalog catalog, SmartParallelRouter router) {
        LinearLayout form = new LinearLayout(ctx);
        form.setOrientation(LinearLayout.VERTICAL);
        int pad = UiTheme.dp(ctx, 20);
        form.setPadding(pad, UiTheme.dp(ctx, 12), pad, UiTheme.dp(ctx, 8));

        EditText hostInput = new EditText(ctx);
        hostInput.setHint("Хост DoT или https://.../dns-query");
        hostInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        form.addView(hostInput);

        EditText nameInput = new EditText(ctx);
        nameInput.setHint("Название (необязательно)");
        form.addView(nameInput);

        String[] catLabels = new String[]{
                "Нейросети и ИИ",
                "YouTube, TG и сайты",
                "Игры и Spotify"
        };
        RouteCategory[] cats = new RouteCategory[]{
                RouteCategory.AI_NEURAL,
                RouteCategory.YOUTUBE_MEDIA,
                RouteCategory.GAMING_STREAMING
        };
        final int[] chosenIdx = {0};

        AlertDialog.Builder b = new AlertDialog.Builder(ctx);
        b.setTitle("Добавить свой DNS-сервер");
        b.setSingleChoiceItems(catLabels, 0, (d, which) -> chosenIdx[0] = which);
        b.setView(form);
        b.setPositiveButton("Добавить", (d, w) -> {
            String addr = hostInput.getText().toString().trim();
            String nm = nameInput.getText().toString().trim();
            DnsEndpoint created = PrefsManager.addCustomServer(ctx, nm, addr, cats[chosenIdx[0]]);
            if (created != null) {
                catalog.addCustomEndpoint(created);
                router.triggerImmediateProbeAsync();
                renderServersTab();
                Toast.makeText(ctx, "Добавлен сервер: " + created.displayHost, Toast.LENGTH_SHORT).show();
            }
        });
        b.setNegativeButton("Отмена", null);
        b.show();
    }

    // =========================================================================
    // TAB 2: RUSSIAN BANKING & STATE APPS DIRECT BYPASS
    // =========================================================================
    private void renderRuBypassTab() {
        LinearLayout card = new LinearLayout(ctx);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(UiTheme.roundedBox(ctx, 0xFF0E162B, UiTheme.COLOR_BORDER_SUBTLE, 1f, 16f));
        int p = UiTheme.dp(ctx, 14);
        card.setPadding(p, p, p, p);

        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(ctx);
        title.setText("Прямой обход для банков РФ и Госуслуг");
        title.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
        title.setTextSize(14f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        row.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Switch sw = new Switch(ctx);
        sw.setChecked(PrefsManager.isRuAppsBypassEnabled(ctx));
        sw.setOnCheckedChangeListener((btn, checked) -> {
            PrefsManager.setRuAppsBypassEnabled(ctx, checked);
            if (VpnStateBus.get().getState() == VpnStateBus.VpnState.CONNECTED) {
                Intent reload = new Intent(ctx, SpektrVpnService.class)
                        .setAction(SpektrVpnService.ACTION_RELOAD_RULES);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    ctx.startForegroundService(reload);
                } else {
                    ctx.startService(reload);
                }
            }
            Toast.makeText(ctx, checked
                    ? "Банки РФ исключены из VPN (0 мс)"
                    : "Обход приложений РФ отключён", Toast.LENGTH_SHORT).show();
        });
        row.addView(sw);
        card.addView(row);

        TextView desc = new TextView(ctx);
        desc.setText("Когда включено:\n\n"
                + "• Мобильные приложения банков РФ (СберБанк, Т-Банк, Альфа-Банк, ВТБ, Райффайзен, Газпромбанк, СБПэй, Mir Pay), Госуслуги, Мой Налог, Ozon, Wildberries, Авито, Яндекс Go и VK полностью исключены из VPN-интерфейса на уровне ядра Android — они даже не видят включённый VPN и работают без предупреждений.\n\n"
                + "• Все сайты в доменных зонах .ru, .рф, .su, .by в браузерах также автоматически разрешаются напрямую с нулевой задержкой.");
        desc.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
        desc.setTextSize(12.5f);
        desc.setLineSpacing(0f, 1.25f);
        desc.setPadding(0, UiTheme.dp(ctx, 10), 0, 0);
        card.addView(desc);

        contentContainer.addView(card);
    }

    // =========================================================================
    // TAB 3: SUPER-MODE (Xray Full TUN + DPI + Auto-VLESS + Tor + Watchdog)
    // =========================================================================
    private void renderSuperModeTab() {
        boolean ultra = PrefsManager.isUltraModeEnabled(ctx);
        VpnStateBus bus = VpnStateBus.get();
        boolean connected = bus.getState() == VpnStateBus.VpnState.CONNECTED;

        // ---- 1. Mode card ----
        LinearLayout modeCard = makeCard();
        modeCard.addView(makeSwitchRow(
                "Супер-режим (Ultra)",
                "Xray Full TUN + DPI Fragment + Авто-VLESS + Tor-мост РФ",
                ultra,
                checked -> {
                    PrefsManager.setUltraModeEnabled(ctx, checked);
                    restartVpnService();
                    Toast.makeText(ctx, checked
                            ? "Супер-режим: полный туннель Xray с автоподбором ключей"
                            : "Smart-DNS: только DNS через VPN, медиа напрямую", Toast.LENGTH_SHORT).show();
                }
        ));

        TextView modeStatus = new TextView(ctx);
        modeStatus.setText(connected
                ? (ultra ? "● Активен Супер-режим" : "● Активен Smart-DNS + DPI")
                : "○ Выключен — включи кнопкой на главном экране");
        modeStatus.setTextColor(connected ? UiTheme.COLOR_MINT_GLOW : UiTheme.COLOR_TEXT_SECONDARY);
        modeStatus.setTextSize(12f);
        modeStatus.setTypeface(Typeface.MONOSPACE);
        modeStatus.setPadding(0, UiTheme.dp(ctx, 8), 0, 0);
        modeCard.addView(modeStatus);
        contentContainer.addView(modeCard);

        // ---- 2. Live node / speed card ----
        LinearLayout liveCard = makeCard();
        liveCard.addView(makeSectionTitle("Живой статус туннеля"));

        liveCard.addView(makeKeyValueRow("Узел", bus.getXrayNodeName().isEmpty()
                ? (SeedVlessCatalog.getDefaultNode() != null
                    ? SeedVlessCatalog.getDefaultNode().displayName() + " (резерв)"
                    : "—")
                : bus.getXrayNodeName()));
        long delay = bus.getXrayDelayMs();
        liveCard.addView(makeKeyValueRow("Задержка", delay > 0 ? delay + " мс" : "—"));
        liveCard.addView(makeKeyValueRow("↓ Принято", formatBytes(bus.getXrayDownlinkBytes())));
        liveCard.addView(makeKeyValueRow("↑ Отправлено", formatBytes(bus.getXrayUplinkBytes())));
        liveCard.addView(makeKeyValueRow("Авто-переключений", String.valueOf(bus.getWatchdogSwaps())));
        if (!bus.getXrayStatusLine().isEmpty()) {
            TextView st = new TextView(ctx);
            st.setText(bus.getXrayStatusLine());
            st.setTextColor(0xB8E2E8F0);
            st.setTextSize(11f);
            st.setTypeface(Typeface.MONOSPACE);
            st.setPadding(0, UiTheme.dp(ctx, 6), 0, 0);
            liveCard.addView(st);
        }
        contentContainer.addView(liveCard);

        // ---- 3. Watchdog card ----
        LinearLayout wdCard = makeCard();
        wdCard.addView(makeSwitchRow(
                "Система слежки (Live Watchdog)",
                "Каждые 30 сек проверяет трафик и задержку. Если поток встал — "
                        + "мгновенно переключает на резервный узел без разрыва соединения.",
                PrefsManager.isWatchdogEnabled(ctx),
                checked -> {
                    PrefsManager.setWatchdogEnabled(ctx, checked);
                    Toast.makeText(ctx, checked
                            ? "Слежка включена: авто-переключение при зависании"
                            : "Слежка выключена", Toast.LENGTH_SHORT).show();
                }
        ));
        contentContainer.addView(wdCard);

        // ---- 4. DPI fragment card ----
        LinearLayout fragCard = makeCard();
        fragCard.addView(makeSwitchRow(
                "DPI-обход (TLS Fragment)",
                "Разбивает TLS-приветствие на части, чтобы ТСПУ не распознал "
                        + "соединение. Включён по умолчанию для мобильных операторов РФ.",
                PrefsManager.isFragmentEnabled(ctx),
                checked -> {
                    PrefsManager.setFragmentEnabled(ctx, checked);
                    restartVpnService();
                }
        ));
        contentContainer.addView(fragCard);

        // ---- 4b. Tor / .onion card ----
        LinearLayout torCard = makeCard();
        torCard.addView(makeSwitchRow(
                "Tor и .onion (встроенный)",
                "Встроенный Tor без Orbot. Трафик Tor идёт через тот же VLESS-туннель, "
                        + "поэтому блэклисты ТСПУ его не ломают. Включи, если нужны .onion-сайты.",
                PrefsManager.isTorEnabled(ctx),
                checked -> {
                    PrefsManager.setTorEnabled(ctx, checked);
                    if (checked) {
                        Toast.makeText(ctx, "Tor запустится через ~30–60 с после подключения",
                                Toast.LENGTH_LONG).show();
                    }
                    restartVpnService();
                }
        ));
        TextView torState = new TextView(ctx);
        String ts = VpnStateBus.get().getXrayStatusLine();
        torState.setText(ts != null && ts.startsWith("Tor:") ? ts : "Tor: выключен");
        torState.setTextColor(0xB894A3B8);
        torState.setTextSize(11f);
        torState.setTypeface(Typeface.MONOSPACE);
        torState.setPadding(0, UiTheme.dp(ctx, 6), 0, 0);
        torCard.addView(torState);
        contentContainer.addView(torCard);

        // ---- 5. Custom VLESS key ----
        LinearLayout keyCard = makeCard();
        keyCard.addView(makeSectionTitle("Свой ключ VLESS / Trojan / SS"));
        String custom = PrefsManager.getCustomVlessUri(ctx);
        TextView keyState = new TextView(ctx);
        keyState.setText(custom == null || custom.isEmpty()
                ? "не задан — используется авто-пул из 25 проверенных узлов"
                : (custom.length() > 46 ? custom.substring(0, 46) + "…" : custom));
        keyState.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
        keyState.setTextSize(11.5f);
        keyState.setTypeface(Typeface.MONOSPACE);
        keyState.setPadding(0, UiTheme.dp(ctx, 6), 0, UiTheme.dp(ctx, 8));
        keyCard.addView(keyState);

        TextView addKeyBtn = makeActionButton("Вставить свой ключ", UiTheme.COLOR_INDIGO);
        addKeyBtn.setOnClickListener(v -> showCustomKeyDialog());
        keyCard.addView(addKeyBtn);
        contentContainer.addView(keyCard);

        // ---- 6. Widget + QS tile card ----
        LinearLayout addCard = makeCard();
        addCard.addView(makeSectionTitle("Быстрый доступ"));

        TextView widgetBtn = makeActionButton("Добавить виджет на главный экран", UiTheme.COLOR_MINT_GLOW);
        widgetBtn.setOnClickListener(v -> requestPinWidget());
        addCard.addView(widgetBtn);

        TextView tileBtn = makeActionButton("Добавить кнопку в шторку", UiTheme.COLOR_INDIGO);
        tileBtn.setOnClickListener(v -> requestAddTile());
        LinearLayout.LayoutParams tlp2 = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        tlp2.topMargin = UiTheme.dp(ctx, 8);
        addCard.addView(tileBtn, tlp2);

        TextView seedInfo = new TextView(ctx);
        seedInfo.setText("Встроенный пул: " + SeedVlessCatalog.getSeedCount()
                + " узлов (JP/HK/SG/DE/NL/FI/CA/US) — проверены вручную\n"
                + "Ленты ключей: 8 CDN-источников, обновление каждые 15 мин");
        seedInfo.setTextColor(0x8894A3B8);
        seedInfo.setTextSize(10.8f);
        seedInfo.setLineSpacing(0f, 1.25f);
        seedInfo.setPadding(0, UiTheme.dp(ctx, 10), 0, 0);
        addCard.addView(seedInfo);
        contentContainer.addView(addCard);
    }

    private LinearLayout makeCard() {
        LinearLayout card = new LinearLayout(ctx);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(UiTheme.roundedBox(ctx, 0xFF0E162B, UiTheme.COLOR_BORDER_SUBTLE, 1f, 16f));
        int p = UiTheme.dp(ctx, 14);
        card.setPadding(p, p, p, p);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = UiTheme.dp(ctx, 12);
        card.setLayoutParams(lp);
        return card;
    }

    private TextView makeSectionTitle(String text) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
        tv.setTextSize(14f);
        tv.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        tv.setPadding(0, 0, 0, UiTheme.dp(ctx, 8));
        return tv;
    }

    private LinearLayout makeKeyValueRow(String key, String value) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, UiTheme.dp(ctx, 3), 0, UiTheme.dp(ctx, 3));

        TextView k = new TextView(ctx);
        k.setText(key);
        k.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
        k.setTextSize(12f);
        row.addView(k, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView v = new TextView(ctx);
        v.setText(value);
        v.setTextColor(UiTheme.COLOR_MINT_GLOW);
        v.setTextSize(12f);
        v.setTypeface(Typeface.MONOSPACE);
        v.setSingleLine(true);
        row.addView(v);
        return row;
    }

    private interface OnSwitchChanged {
        void onChanged(boolean checked);
    }

    private LinearLayout makeSwitchRow(String title, String desc, boolean checked, OnSwitchChanged cb) {
        LinearLayout col = new LinearLayout(ctx);
        col.setOrientation(LinearLayout.VERTICAL);

        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);

        TextView t = new TextView(ctx);
        t.setText(title);
        t.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
        t.setTextSize(14f);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        row.addView(t, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Switch sw = new Switch(ctx);
        sw.setChecked(checked);
        sw.setOnCheckedChangeListener((btn, isChecked) -> cb.onChanged(isChecked));
        row.addView(sw);
        col.addView(row);

        TextView d = new TextView(ctx);
        d.setText(desc);
        d.setTextColor(UiTheme.COLOR_TEXT_SECONDARY);
        d.setTextSize(11.5f);
        d.setLineSpacing(0f, 1.25f);
        d.setPadding(0, UiTheme.dp(ctx, 4), UiTheme.dp(ctx, 10), 0);
        col.addView(d);
        return col;
    }

    private TextView makeActionButton(String label, int accentColor) {
        TextView btn = new TextView(ctx);
        btn.setText(label);
        btn.setGravity(Gravity.CENTER);
        btn.setTextColor(accentColor);
        btn.setTextSize(13f);
        btn.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        btn.setBackground(UiTheme.roundedBox(ctx, 0x1F10B981, 0x556EE7B7, 1f, 12f));
        btn.setPadding(UiTheme.dp(ctx, 12), UiTheme.dp(ctx, 11), UiTheme.dp(ctx, 12), UiTheme.dp(ctx, 11));
        return btn;
    }

    private void showCustomKeyDialog() {
        EditText et = new EditText(ctx);
        et.setHint("vless://uuid@host:443?security=reality&pbk=...");
        et.setTextColor(UiTheme.COLOR_TEXT_PRIMARY);
        et.setHintTextColor(0x8894A3B8);
        et.setTextSize(12f);
        et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        et.setPadding(UiTheme.dp(ctx, 16), UiTheme.dp(ctx, 12), UiTheme.dp(ctx, 16), UiTheme.dp(ctx, 12));
        String cur = PrefsManager.getCustomVlessUri(ctx);
        if (cur != null) et.setText(cur);

        new AlertDialog.Builder(ctx)
                .setTitle("Свой ключ (vless / trojan / ss)")
                .setMessage("Вставь ссылку из v2rayNG, Happ или Telegram-канала. "
                        + "Оставь пустым для авто-пула.")
                .setView(et)
                .setPositiveButton("Сохранить", (d, w) -> {
                    String val = et.getText() != null ? et.getText().toString().trim() : "";
                    if (val.isEmpty()) {
                        PrefsManager.setCustomVlessUri(ctx, null);
                        Toast.makeText(ctx, "Ключ очищен — работает авто-пул", Toast.LENGTH_SHORT).show();
                        restartVpnService();
                        return;
                    }
                    app.spektr.smartdns.xray.VlessNode node =
                            app.spektr.smartdns.xray.VlessUriParser.parse(val, "custom");
                    if (node == null) {
                        Toast.makeText(ctx, "Ключ не распознан или SNI отклонён (bait/чёрный список ТСПУ)",
                                Toast.LENGTH_LONG).show();
                        return;
                    }
                    PrefsManager.setCustomVlessUri(ctx, val);
                    Toast.makeText(ctx, "Ключ принят: " + node.displayName(), Toast.LENGTH_SHORT).show();
                    restartVpnService();
                })
                .setNegativeButton("Отмена", null)
                .show();
    }

    private void requestPinWidget() {
        try {
            AppWidgetManager mgr = AppWidgetManager.getInstance(ctx);
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                Toast.makeText(ctx, "Виджеты на этот Android добавляются долгим нажатием на рабочий стол → «Виджеты» → Спектр",
                        Toast.LENGTH_LONG).show();
                return;
            }
            if (!mgr.isRequestPinAppWidgetSupported()) {
                Toast.makeText(ctx, "Лаунчер не поддерживает автодобавление: рабочий стол → «Виджеты» → Спектр",
                        Toast.LENGTH_LONG).show();
                return;
            }
            ComponentName provider = new ComponentName(ctx, app.spektr.smartdns.vpn.SpektrWidgetProvider.class);
            boolean asked = mgr.requestPinAppWidget(provider, null, null);
            Toast.makeText(ctx, asked
                    ? "Подтверди добавление виджета на главном экране"
                    : "Не удалось запросить виджет", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(ctx, "Виджет: рабочий стол → «Виджеты» → Спектр", Toast.LENGTH_LONG).show();
        }
    }

    private void requestAddTile() {
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                StatusBarManager sbm = ctx.getSystemService(StatusBarManager.class);
                if (sbm != null) {
                    ComponentName tile = new ComponentName(ctx, app.spektr.smartdns.vpn.SpektrTileService.class);
                    sbm.requestAddTileService(tile, "Спектр VPN", android.graphics.drawable.Icon.createWithResource(ctx,
                            app.spektr.smartdns.R.drawable.ic_stat_spektr),
                            ctx.getMainExecutor(), new java.util.function.Consumer<Integer>() {
                                @Override
                                public void accept(Integer result) {
                                    Toast.makeText(ctx,
                                            result != null && result == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED
                                                    ? "Кнопка добавлена в шторку"
                                                    : "Открой шторку → «Изменить» → перетащи «Спектр VPN»",
                                            Toast.LENGTH_LONG).show();
                                }
                            });
                    return;
                }
            }
            Toast.makeText(ctx, "Открой шторку → «Изменить» → перетащи «Спектр VPN»",
                    Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(ctx, "Открой шторку → «Изменить» → перетащи «Спектр VPN»",
                    Toast.LENGTH_LONG).show();
        }
    }

    private void restartVpnService() {
        if (VpnStateBus.get().getState() == VpnStateBus.VpnState.DISCONNECTED) return;
        Intent reload = new Intent(ctx, SpektrVpnService.class)
                .setAction(SpektrVpnService.ACTION_SWITCH_MODE);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.startForegroundService(reload);
        } else {
            ctx.startService(reload);
        }
    }

    private static String formatBytes(long bytes) {
        if (bytes <= 0) return "0 Б";
        if (bytes < 1024) return bytes + " Б";
        if (bytes < 1024 * 1024) return String.format(Locale.ROOT, "%.1f КБ", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024) return String.format(Locale.ROOT, "%.1f МБ", bytes / (1024.0 * 1024.0));
        return String.format(Locale.ROOT, "%.2f ГБ", bytes / (1024.0 * 1024.0 * 1024.0));
    }

    @Override
    protected void onStart() {
        super.onStart();
        VpnStateBus.get().addListener(this);
    }

    @Override
    protected void onStop() {
        VpnStateBus.get().removeListener(this);
        super.onStop();
    }

    @Override
    public void onStateChanged(VpnStateBus.VpnState state) {
        if (activeTab == 0) refreshLiveLogsList();
        else if (activeTab == 3) renderSuperModeTab();
    }

    @Override
    public void onRoutesUpdated() {
        if (activeTab == 1) renderServersTab();
    }

    @Override
    public void onNewQueryLog(DnsQueryLogEntry entry) {
        if (activeTab == 0) refreshLiveLogsList();
    }
}
