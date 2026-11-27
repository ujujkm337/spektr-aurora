package app.spektr.smartdns.vpn;

import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

import app.spektr.smartdns.ui.MainActivity;

/**
 * Android Quick Settings Curtain Tile ("Спектр VPN") for 1-tap toggling anywhere on the phone.
 */
public final class SpektrTileService extends TileService implements VpnStateBus.Listener {

    @Override
    public void onStartListening() {
        super.onStartListening();
        VpnStateBus.get().addListener(this);
        syncTileState();
    }

    @Override
    public void onStopListening() {
        VpnStateBus.get().removeListener(this);
        super.onStopListening();
    }

    @Override
    public void onClick() {
        super.onClick();
        VpnStateBus.VpnState st = VpnStateBus.get().getState();
        if (st == VpnStateBus.VpnState.CONNECTED || st == VpnStateBus.VpnState.CONNECTING) {
            Intent stop = new Intent(this, SpektrVpnService.class).setAction(SpektrVpnService.ACTION_STOP);
            startService(stop);
            return;
        }

        Intent prep = VpnService.prepare(this);
        if (prep == null) {
            Intent start = new Intent(this, SpektrVpnService.class).setAction(SpektrVpnService.ACTION_START);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(start);
            } else {
                startService(start);
            }
        } else {
            Intent openApp = new Intent(this, MainActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    .putExtra(MainActivity.EXTRA_AUTO_START, true);
            startActivityAndCollapse(openApp);
        }
    }

    private void syncTileState() {
        Tile tile = getQsTile();
        if (tile == null) return;
        VpnStateBus.VpnState st = VpnStateBus.get().getState();
        if (st == VpnStateBus.VpnState.CONNECTED) {
            tile.setState(Tile.STATE_ACTIVE);
            tile.setLabel("Спектр • Активен");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                String node = VpnStateBus.get().getXrayNodeName();
                boolean ultra = PrefsManager.isUltraModeEnabled(this);
                tile.setSubtitle(ultra
                        ? ("Супер-режим" + (node != null && !node.isEmpty() ? " · " + node : ""))
                        : "Smart-DNS Вкл");
            }
        } else if (st == VpnStateBus.VpnState.CONNECTING) {
            tile.setState(Tile.STATE_ACTIVE);
            tile.setLabel("Спектр...");
        } else {
            tile.setState(Tile.STATE_INACTIVE);
            tile.setLabel("Спектр VPN");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.setSubtitle("Выключен");
            }
        }
        tile.updateTile();
    }

    @Override
    public void onStateChanged(VpnStateBus.VpnState state) {
        syncTileState();
    }

    @Override
    public void onRoutesUpdated() {}

    @Override
    public void onNewQueryLog(app.spektr.smartdns.model.DnsQueryLogEntry entry) {}
}
