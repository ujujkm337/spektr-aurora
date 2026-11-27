package app.spektr.smartdns.vpn;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.Context;
import android.content.Intent;
import android.widget.RemoteViews;

import app.spektr.smartdns.R;
import app.spektr.smartdns.ui.MainActivity;

/**
 * Android Home Screen Widget ("Спектр") — 1-tap VPN toggle + live status.
 * Pin it via AppWidgetManager.requestPinAppWidget() from the app UI.
 */
public final class SpektrWidgetProvider extends AppWidgetProvider implements VpnStateBus.Listener {

    private static volatile android.content.Context appCtx;

    private static void remember(Context context) {
        if (context != null && appCtx == null) {
            appCtx = context.getApplicationContext();
        }
    }

    @Override
    public void onUpdate(Context context, AppWidgetManager manager, int[] appWidgetIds) {
        remember(context);
        VpnStateBus.get().addListener(this);
        for (int id : appWidgetIds) {
            updateWidget(context, manager, id);
        }
    }

    @Override
    public void onEnabled(Context context) {
        remember(context);
        VpnStateBus.get().addListener(this);
    }

    @Override
    public void onDisabled(Context context) {
        VpnStateBus.get().removeListener(this);
    }

    public static void updateAll(Context context) {
        AppWidgetManager manager = AppWidgetManager.getInstance(context);
        int[] ids = manager.getAppWidgetIds(new android.content.ComponentName(context, SpektrWidgetProvider.class));
        for (int id : ids) {
            updateWidget(context, manager, id);
        }
    }

    private static void updateWidget(Context context, AppWidgetManager manager, int appWidgetId) {
        VpnStateBus.VpnState st = VpnStateBus.get().getState();
        boolean ultra = PrefsManager.isUltraModeEnabled(context);

        RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_spektr);

        String statusText;
        String nodeText;
        if (st == VpnStateBus.VpnState.CONNECTED) {
            statusText = ultra ? "● Супер-режим активен" : "● Smart-DNS активен";
            String node = VpnStateBus.get().getXrayNodeName();
            long delay = VpnStateBus.get().getXrayDelayMs();
            if (ultra && node != null && !node.isEmpty()) {
                nodeText = node + (delay > 0 ? " • " + delay + "мс" : "");
            } else {
                nodeText = "Все потоки работают";
            }
        } else if (st == VpnStateBus.VpnState.CONNECTING) {
            statusText = "◌ Подключение...";
            nodeText = "Подбираем лучший ключ";
        } else {
            statusText = "○ Выключен";
            nodeText = "Нажми, чтобы включить";
        }

        views.setTextViewText(R.id.widget_status, statusText);
        views.setTextViewText(R.id.widget_node, nodeText);

        // Tap on widget body -> open app
        Intent openIntent = new Intent(context, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(
                context, 0, openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        views.setOnClickPendingIntent(R.id.widget_root, openPi);

        // Power button -> toggle VPN
        Intent toggleIntent = new Intent(context, SpektrVpnService.class);
        if (st == VpnStateBus.VpnState.CONNECTED || st == VpnStateBus.VpnState.CONNECTING) {
            toggleIntent.setAction(SpektrVpnService.ACTION_STOP);
        } else {
            toggleIntent.setAction(SpektrVpnService.ACTION_START);
        }
        PendingIntent togglePi = PendingIntent.getService(
                context, 1, toggleIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        views.setOnClickPendingIntent(R.id.widget_power, togglePi);

        manager.updateAppWidget(appWidgetId, views);
    }

    @Override
    public void onStateChanged(VpnStateBus.VpnState state) {
        android.content.Context c = appCtx;
        if (c != null) {
            try {
                updateAll(c);
            } catch (Throwable ignored) {}
        }
    }

    @Override
    public void onRoutesUpdated() {}

    @Override
    public void onNewQueryLog(app.spektr.smartdns.model.DnsQueryLogEntry entry) {}
}
