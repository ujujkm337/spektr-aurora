package app.spektr.smartdns.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.service.quicksettings.TileService;

import app.spektr.smartdns.R;
import app.spektr.smartdns.dns.BootstrapResolver;
import app.spektr.smartdns.dns.DnsServerCatalog;
import app.spektr.smartdns.dns.DomainRouter;
import app.spektr.smartdns.dns.IpPacketUtils;
import app.spektr.smartdns.dns.SocketProtector;
import app.spektr.smartdns.dns.SmartParallelRouter;
import app.spektr.smartdns.dns.UpstreamTransport;
import app.spektr.smartdns.model.DnsEndpoint;
import app.spektr.smartdns.model.RouteCategory;
import app.spektr.smartdns.ui.MainActivity;
import app.spektr.smartdns.xray.NodeSelector;
import app.spektr.smartdns.xray.TorManager;
import app.spektr.smartdns.xray.SeedVlessCatalog;
import app.spektr.smartdns.xray.TrafficWatchdog;
import app.spektr.smartdns.xray.VlessKeyHarvester;
import app.spektr.smartdns.xray.VlessNode;
import app.spektr.smartdns.xray.VlessUriParser;
import app.spektr.smartdns.xray.XrayConfigBuilder;
import app.spektr.smartdns.xray.XrayEngine;
import app.spektr.smartdns.xray.XrayHealthChecker;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Production Android VpnService with two modes:
 *
 *  SUPER-MODE (Ultra, default): Xray-core v26 Full TUN + DPI Fragment +
 *  Auto-VLESS (live CDN harvest + warm-standby pool) + Tor bridge
 *  (127.0.0.1:10808/10809) + Smart-DNS + Live Watchdog auto-failover.
 *
 *  SMART-DNS MODE: lightweight DNS-only TUN (10.215.173.2/32) with the
 *  parallel Smart-DNS router. Media/AI data flows natively at full speed.
 *
 * CRASH-FIXES (v2.0):
 *  - onStartCommand() calls startForeground() IMMEDIATELY (ANR-safe), then
 *    dispatches all heavy work (Builder.establish, router/Xray start/stop,
 *    socket closes) to a background executor. Nothing blocking ever runs
 *    on the Main thread.
 *  - Notification action uses the valid vector icon R.drawable.ic_stat_spektr
 *    (icon id 0 crashed the notification builder on some OEM builds).
 */
public final class SpektrVpnService extends VpnService {

    public static final String ACTION_START = "app.spektr.smartdns.ACTION_START";
    public static final String ACTION_STOP = "app.spektr.smartdns.ACTION_STOP";
    public static final String ACTION_RELOAD_RULES = "app.spektr.smartdns.ACTION_RELOAD_RULES";
    public static final String ACTION_SWITCH_MODE = "app.spektr.smartdns.ACTION_SWITCH_MODE";

    private static final String CHANNEL_ID = "spektr_vpn_channel";
    private static final int NOTIFICATION_ID = 1042;

    private static final String TUN_CLIENT_IP = "10.215.173.1";
    private static final String TUN_DNS_SERVER_IP = "10.215.173.2";

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final Object tunWriteLock = new Object();
    private final ExecutorService bgExecutor =
            Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "spektr-vpn-bg");
                t.setDaemon(true);
                return t;
            });

    private volatile ParcelFileDescriptor vpnInterface;
    private volatile Thread tunReaderThread;
    private volatile SmartParallelRouter router;
    private volatile UpstreamTransport transport;
    private volatile VlessKeyHarvester harvester;
    private volatile TrafficWatchdog watchdog;
    private volatile boolean ultraMode = true;
    private ConnectivityManager.NetworkCallback networkCallback;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;

        if (ACTION_STOP.equals(action)) {
            // CRASH-FIX: stop work (socket closes, Xray stopLoop) must run off Main.
            bgExecutor.execute(this::stopVpnInternal);
            return START_NOT_STICKY;
        }

        // CRASH-FIX: promote to foreground IMMEDIATELY so the system never
        // kills us with an ANR, then do all heavy lifting in background.
        ensureNotificationChannel();
        try {
            promoteToForeground(buildStatusNotification("Запуск..."));
        } catch (Throwable ignored) {}

        if (ACTION_SWITCH_MODE.equals(action) || ACTION_RELOAD_RULES.equals(action)) {
            bgExecutor.execute(() -> {
                if (running.get()) {
                    stopVpnInternal();
                }
                startVpnInternal();
            });
            return START_STICKY;
        }

        if (!running.get()) {
            bgExecutor.execute(this::startVpnInternal);
        }
        return START_STICKY;
    }

    private void startVpnInternal() {
        if (running.get()) return;
        ultraMode = PrefsManager.isUltraModeEnabled(this);
        VpnStateBus.get().updateState(VpnStateBus.VpnState.CONNECTING);

        if (ultraMode) {
            startUltraMode();
        } else {
            startSmartDnsMode();
        }
    }

    // =========================================================================
    // SUPER-MODE (Ultra): Xray Full TUN
    // =========================================================================
    private void startUltraMode() {
        try {
            // 1. Pick node: custom URI > saved active > seed default.
            VlessNode node = resolveActiveNode();
            if (node == null) {
                // No usable node — fall back to Smart-DNS mode gracefully.
                startSmartDnsMode();
                return;
            }

            // 2. Build Xray config from a LADDER: primary + up to 3 failover
            //    nodes, all inside one core with a leastPing balancer. This is
            //    what keeps YouTube/Telegram alive when one node dies.
            XrayConfigBuilder.Options opt = new XrayConfigBuilder.Options();
            opt.fragmentEnabled = PrefsManager.isFragmentEnabled(this);
            opt.torEnabled = PrefsManager.isTorEnabled(this);
            opt.torSocksPort = TorManager.TOR_SOCKS_PORT;
            opt.ruBypassEnabled = PrefsManager.isRuAppsBypassEnabled(this);
            if (this.harvester == null) {
                this.harvester = new VlessKeyHarvester();
            }

            // Candidates: custom/saved node first, then verified seeds, then the
            // harvest pool (if a previous harvest already ran).
            java.util.List<VlessNode> candidates = new java.util.ArrayList<VlessNode>();
            candidates.add(node);
            for (VlessNode seed : SeedVlessCatalog.getSeedNodes()) {
                if (!seed.shortIdKey().equals(node.shortIdKey())) candidates.add(seed);
            }
            if (harvester != null) {
                for (VlessNode pn : harvester.getWarmStandbyPool()) {
                    boolean dup = false;
                    for (VlessNode c : candidates) {
                        if (c.shortIdKey().equals(pn.shortIdKey())) { dup = true; break; }
                    }
                    if (!dup) candidates.add(pn);
                }
            }

            // Verify each important service independently. A node that passes
            // only gstatic/YouTube must not be used for Telegram or Gemini.
            NodeSelector.Selection selection = NodeSelector.selectForServices(candidates, 5, 12000L,
                    msg -> VpnStateBus.get().updateXrayStatus(
                            node.displayName(), -1L, 0L, 0L, 0,
                            "Проверяю сервисы и подбираю узлы… " + msg));
            List<VlessNode> ladder = new java.util.ArrayList<VlessNode>(selection.ladder);
            if (ladder.isEmpty()) ladder.add(node);
            opt.telegramAppNodes = selection.telegramAppNodes;
            opt.telegramWebNodes = selection.telegramWebNodes;
            opt.youtubeNodes = selection.youtubeNodes;
            opt.geminiNodes = selection.geminiNodes;
            opt.chatgptNodes = selection.chatgptNodes;
            VpnStateBus.get().updateXrayStatus(node.displayName(), -1L, 0L, 0L, 0,
                    "Сервисные пулы готовы: " + selection.summary());

            String configJson = XrayConfigBuilder.build(ladder, opt);

            // 3. Establish Full-TUN interface (all traffic into Xray).
            Builder builder = new Builder()
                    .setSession("Спектр • Супер-режим")
                    .setMtu(1500)
                    .addAddress("10.215.173.1", 30)
                    .addRoute("0.0.0.0", 0)
                    .addRoute("::", 0)
                    .addDnsServer("1.1.1.1")
                    .addDnsServer("8.8.8.8");

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false);
            }
            Intent configureIntent = new Intent(this, MainActivity.class);
            PendingIntent pi = PendingIntent.getActivity(
                    this, 0, configureIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
            );
            builder.setConfigureIntent(pi);

            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {}

            if (PrefsManager.isRuAppsBypassEnabled(this)) {
                PackageManager pm = getPackageManager();
                for (String pkg : DnsServerCatalog.RU_BYPASS_PACKAGES) {
                    try {
                        pm.getPackageInfo(pkg, 0);
                        builder.addDisallowedApplication(pkg);
                    } catch (PackageManager.NameNotFoundException ignored) {}
                }
            }

            ParcelFileDescriptor established = builder.establish();
            if (established == null) {
                stopVpnInternal();
                return;
            }
            this.vpnInterface = established;
            int tunFd = established.getFd();

            // 4. Start Xray core on the TUN fd (background thread — safe).
            XrayEngine engine = XrayEngine.get();
            engine.setStatusListener(new XrayEngine.StatusListener() {
                @Override
                public void onXrayStatus(String message) {
                    VpnStateBus.get().updateXrayStatus(
                            engine.getActiveNode() != null ? engine.getActiveNode().displayName() : "",
                            VpnStateBus.get().getXrayDelayMs(),
                            VpnStateBus.get().getXrayUplinkBytes(),
                            VpnStateBus.get().getXrayDownlinkBytes(),
                            VpnStateBus.get().getWatchdogSwaps(),
                            message);
                }

                @Override
                public void onXrayError(String message) {
                    VpnStateBus.get().updateXrayStatus(
                            "", -1L, 0L, 0L, VpnStateBus.get().getWatchdogSwaps(), message);
                }
            });
            engine.startLoopAsync(this, configJson, tunFd, node);
            PrefsManager.setActiveVlessUri(this, node.rawUri);

            // 4b. Verify the local Xray bridge really serves traffic through the
            // VpnService fd. If the native tunnel did not come up, roll back to
            // Smart-DNS instead of leaving the user with a black-holed network.
            // IMPORTANT: if the core is alive but the bridge did not answer,
            // retry once with a reduced config before giving up. A transient
            // "all nodes busy" moment must not silently downgrade the user to
            // Smart-DNS (that is how v2.0 ended up with "YouTube dead").
            boolean bridgeOk = XrayHealthChecker.waitForBridge(9000);
            if (!bridgeOk) {
                VpnStateBus.get().updateXrayStatus(node.displayName(), -1L, 0L, 0L, 0,
                        "Мост не ответил — перезапускаю ядро на одном узле…");
                String simpleConfig = XrayConfigBuilder.build(node, opt);
                engine.startLoopAsync(this, simpleConfig, tunFd, node);
                bridgeOk = XrayHealthChecker.waitForBridge(7000);
            }
            if (!bridgeOk) {
                VpnStateBus.get().updateXrayStatus(node.displayName(), -1L, 0L, 0L, 0,
                        "Туннель не поднялся — включён Smart-DNS (Xray перезапустится при смене сети)");
                teardownUltraSilently();
                startSmartDnsMode();
                return;
            }

            // 4c. Embedded Tor (after the tunnel is up, because Tor bootstraps
            //     THROUGH the tunnel — that is what makes .onion work in RU).
            if (PrefsManager.isTorEnabled(this)) {
                TorManager tm = TorManager.get();
                tm.setListener((status, percent, detail) -> VpnStateBus.get().updateXrayStatus(
                        engine.getActiveNode() != null ? engine.getActiveNode().displayName() : "",
                        VpnStateBus.get().getXrayDelayMs(),
                        VpnStateBus.get().getXrayUplinkBytes(),
                        VpnStateBus.get().getXrayDownlinkBytes(),
                        VpnStateBus.get().getWatchdogSwaps(),
                        "Tor: " + detail));
                tm.start(this);
            }

            // 5. Harvest fresh keys + start watchdog (background).
            VlessKeyHarvester hv = new VlessKeyHarvester();
            hv.setListener(new VlessKeyHarvester.HarvestListener() {
                @Override
                public void onHarvestProgress(String message) {
                    VpnStateBus.get().updateXrayStatus(
                            node.displayName(),
                            VpnStateBus.get().getXrayDelayMs(),
                            VpnStateBus.get().getXrayUplinkBytes(),
                            VpnStateBus.get().getXrayDownlinkBytes(),
                            VpnStateBus.get().getWatchdogSwaps(),
                            message);
                }

                @Override
                public void onHarvestFailed(String reason) {
                    VpnStateBus.get().updateXrayStatus(
                            node.displayName(),
                            VpnStateBus.get().getXrayDelayMs(),
                            VpnStateBus.get().getXrayUplinkBytes(),
                            VpnStateBus.get().getXrayDownlinkBytes(),
                            VpnStateBus.get().getWatchdogSwaps(),
                            "Поиск ключей не удался: " + reason);
                }

                @Override
                public void onHarvestComplete(List<VlessNode> topPool) {
                    VpnStateBus.get().updateXrayStatus(
                            node.displayName(),
                            VpnStateBus.get().getXrayDelayMs(),
                            VpnStateBus.get().getXrayUplinkBytes(),
                            VpnStateBus.get().getXrayDownlinkBytes(),
                            VpnStateBus.get().getWatchdogSwaps(),
                            "Пул обновлён: Top-" + topPool.size());
                }
            });
            this.harvester = hv;
            hv.harvestAsync();

            TrafficWatchdog wd = new TrafficWatchdog();
            wd.setEnabled(PrefsManager.isWatchdogEnabled(this));
            this.watchdog = wd;
            wd.start(this, tunFd, hv);

            running.set(true);
            VpnStateBus.get().updateState(VpnStateBus.VpnState.CONNECTED);
            requestTileRefresh();
            refreshNotificationSummary();
            registerPhysicalNetworkMonitor();
        } catch (Throwable t) {
            // Ultra failed — degrade gracefully to Smart-DNS.
            // NOTE: must NOT call stopVpnInternal() here, it calls stopSelf().
            teardownUltraSilently();
            startSmartDnsMode();
        }
    }

    /** Tears down a half-started Super-mode without stopping the service. */
    private void teardownUltraSilently() {
        TrafficWatchdog wd = this.watchdog;
        this.watchdog = null;
        if (wd != null) {
            try {
                wd.stop();
            } catch (Throwable ignored) {}
        }
        try {
            XrayEngine.get().stopLoopAsync();
        } catch (Throwable ignored) {}
        ParcelFileDescriptor pfd = this.vpnInterface;
        this.vpnInterface = null;
        if (pfd != null) {
            try {
                pfd.close();
            } catch (Throwable ignored) {}
        }
        this.harvester = null;
    }

    private VlessNode resolveActiveNode() {
        String custom = PrefsManager.getCustomVlessUri(this);
        if (custom != null && !custom.trim().isEmpty()) {
            VlessNode n = VlessUriParser.parse(custom, "custom");
            if (n != null) return n;
        }
        String active = PrefsManager.getActiveVlessUri(this);
        if (active != null && !active.trim().isEmpty()) {
            VlessNode n = VlessUriParser.parse(active, "saved");
            if (n != null) return n;
        }
        return SeedVlessCatalog.getDefaultNode();
    }

    // =========================================================================
    // SMART-DNS MODE (DNS-only TUN, v1.0 engine)
    // =========================================================================
    private void startSmartDnsMode() {
        VpnStateBus.get().updateState(VpnStateBus.VpnState.CONNECTING);
        ensureNotificationChannel();
        promoteToForeground(buildStatusNotification("Запуск параллельных потоков..."));

        DnsServerCatalog catalog = VpnStateBus.get().ensureCatalog(this);
        PrefsManager.loadCustomServersInto(this, catalog);
        DomainRouter domainRouter = new DomainRouter(catalog);

        SocketProtector protector = new SocketProtector() {
            @Override
            public boolean protect(Socket socket) {
                return SpektrVpnService.this.protect(socket);
            }

            @Override
            public boolean protect(DatagramSocket socket) {
                return SpektrVpnService.this.protect(socket);
            }
        };

        BootstrapResolver bootstrap = new BootstrapResolver(catalog, protector);
        UpstreamTransport upTransport = new UpstreamTransport(bootstrap, protector);
        updatePhysicalDnsServers(upTransport);

        SmartParallelRouter parallelRouter = new SmartParallelRouter(catalog, domainRouter, upTransport);
        this.transport = upTransport;
        this.router = parallelRouter;
        VpnStateBus.get().bindServiceRouter(this, catalog, parallelRouter);

        try {
            Builder builder = new Builder()
                    .setSession("Спектр")
                    .setMtu(1500)
                    .addAddress(TUN_CLIENT_IP, 30)
                    .addDnsServer(TUN_DNS_SERVER_IP)
                    .addRoute(TUN_DNS_SERVER_IP, 32);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false);
            }

            Intent configureIntent = new Intent(this, MainActivity.class);
            PendingIntent pi = PendingIntent.getActivity(
                    this, 0, configureIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
            );
            builder.setConfigureIntent(pi);

            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {}

            if (PrefsManager.isRuAppsBypassEnabled(this)) {
                PackageManager pm = getPackageManager();
                for (String pkg : DnsServerCatalog.RU_BYPASS_PACKAGES) {
                    try {
                        pm.getPackageInfo(pkg, 0);
                        builder.addDisallowedApplication(pkg);
                    } catch (PackageManager.NameNotFoundException ignored) {}
                }
            }

            ParcelFileDescriptor established = builder.establish();
            if (established == null) {
                stopVpnInternal();
                return;
            }
            this.vpnInterface = established;
        } catch (Exception e) {
            stopVpnInternal();
            return;
        }

        running.set(true);
        VpnStateBus.get().updateState(VpnStateBus.VpnState.CONNECTED);
        requestTileRefresh();
        SpektrWidgetProvider.updateAll(this);

        parallelRouter.startAutoHealthMonitor();
        registerPhysicalNetworkMonitor();
        refreshNotificationSummary();

        Thread reader = new Thread(this::runTunLoop, "spektr-tun-loop");
        reader.setPriority(Thread.MAX_PRIORITY - 1);
        this.tunReaderThread = reader;
        reader.start();
    }

    private void runTunLoop() {
        ParcelFileDescriptor pfd = this.vpnInterface;
        SmartParallelRouter activeRouter = this.router;
        if (pfd == null || activeRouter == null) return;

        try (FileInputStream in = new FileInputStream(pfd.getFileDescriptor());
             FileOutputStream out = new FileOutputStream(pfd.getFileDescriptor())) {

            byte[] packetBuf = new byte[32767];
            while (running.get() && !Thread.currentThread().isInterrupted()) {
                int len = in.read(packetBuf);
                if (len <= 0) {
                    if (len < 0) break;
                    continue;
                }

                IpPacketUtils.ParsedIpv4Packet parsed = IpPacketUtils.parseIpv4(packetBuf, len);
                if (parsed == null) {
                    continue;
                }

                if (parsed.protocol == IpPacketUtils.PROTO_TCP) {
                    byte[] rst = IpPacketUtils.buildIpv4TcpRst(parsed);
                    if (rst != null) {
                        synchronized (tunWriteLock) {
                            if (running.get()) {
                                out.write(rst);
                            }
                        }
                    }
                } else if (parsed.protocol == IpPacketUtils.PROTO_UDP && parsed.dstPort == 53) {
                    final IpPacketUtils.ParsedIpv4Packet reqPkt = parsed;
                    activeRouter.getWorkerPool().execute(() -> {
                        if (!running.get()) return;
                        byte[] dnsAns = activeRouter.resolveDnsPacket(reqPkt.payload);
                        if (dnsAns == null || !running.get()) return;

                        byte[] ipUdpResp = IpPacketUtils.buildIpv4UdpPacket(
                                reqPkt.dstIp,
                                reqPkt.srcIp,
                                reqPkt.dstPort,
                                reqPkt.srcPort,
                                dnsAns
                        );
                        try {
                            synchronized (tunWriteLock) {
                                if (running.get()) {
                                    out.write(ipUdpResp);
                                }
                            }
                        } catch (IOException ignored) {}
                    });
                }
            }
        } catch (IOException ignored) {
            // Expected when vpnInterface is closed during stop
        } finally {
            if (running.get()) {
                bgExecutor.execute(this::stopVpnInternal);
            }
        }
    }

    /**
     * Builds a brand-new VpnService TUN descriptor for a hot-swap. Xray keeps
     * reading the fd it was given, so each loop gets its own fresh descriptor
     * instead of a detached/closed one.
     */
    private ParcelFileDescriptor openFreshTunPfd() {
        try {
            Builder builder = new Builder()
                    .setSession("Спектр • Супер-режим")
                    .setMtu(1500)
                    .addAddress("10.215.173.1", 30)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("1.1.1.1")
                    .addDnsServer("8.8.8.8");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false);
            }
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {}
            return builder.establish();
        } catch (Throwable t) {
            return null;
        }
    }

    private void registerPhysicalNetworkMonitor() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) return;
        unregisterPhysicalNetworkMonitor();

        NetworkRequest req = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();

        ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                UpstreamTransport tr = SpektrVpnService.this.transport;
                SmartParallelRouter rt = SpektrVpnService.this.router;
                if (tr != null) {
                    LinkProperties lp = cm.getLinkProperties(network);
                    if (lp != null) {
                        tr.setPhysicalDnsServers(lp.getDnsServers());
                    }
                }
                if (rt != null) {
                    rt.clearCache();
                    rt.triggerImmediateProbeAsync();
                }
                refreshNotificationSummary();
            }
        };
        try {
            cm.registerNetworkCallback(req, cb);
            this.networkCallback = cb;
        } catch (Exception ignored) {}
    }

    private void unregisterPhysicalNetworkMonitor() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null && networkCallback != null) {
            try {
                cm.unregisterNetworkCallback(networkCallback);
            } catch (Exception ignored) {}
            networkCallback = null;
        }
    }

    private void updatePhysicalDnsServers(UpstreamTransport upTransport) {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) return;
        try {
            Network active = cm.getActiveNetwork();
            if (active != null) {
                LinkProperties lp = cm.getLinkProperties(active);
                if (lp != null) {
                    List<InetAddress> servers = lp.getDnsServers();
                    upTransport.setPhysicalDnsServers(servers);
                }
            }
        } catch (Exception ignored) {}
    }

    private void refreshNotificationSummary() {
        if (!running.get()) return;
        String summary;
        if (ultraMode) {
            VlessNode cur = XrayEngine.get().getActiveNode();
            long delay = VpnStateBus.get().getXrayDelayMs();
            summary = "Супер-режим • " + (cur != null ? cur.displayName() : "подключение...")
                    + (delay > 0 ? " • " + delay + "мс" : "");
        } else {
            SmartParallelRouter rt = this.router;
            if (rt == null) return;
            DnsEndpoint ai = rt.getActivePrimaryEndpoint(RouteCategory.AI_NEURAL);
            DnsEndpoint yt = rt.getActivePrimaryEndpoint(RouteCategory.YOUTUBE_MEDIA);
            summary = "ИИ: " + (ai != null ? ai.displayHost : "авто")
                    + " • Медиа: " + (yt != null ? yt.displayHost : "авто");
        }
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildStatusNotification(summary));
        }
    }

    private void promoteToForeground(Notification notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
                NotificationChannel ch = new NotificationChannel(
                        CHANNEL_ID,
                        "Спектр Статус",
                        NotificationManager.IMPORTANCE_LOW
                );
                ch.setDescription("Показывает активное состояние Спектр (Супер-режим / Smart-DNS)");
                ch.setShowBadge(false);
                nm.createNotificationChannel(ch);
            }
        }
    }

    private Notification buildStatusNotification(String subtitle) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(
                this, 1, openIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Intent stopIntent = new Intent(this, SpektrVpnService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 2, stopIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Notification.Builder nb = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        nb.setSmallIcon(R.drawable.ic_stat_spektr)
                .setContentTitle(ultraMode ? "Спектр • Супер-режим активен" : "Спектр • Smart-DNS активен")
                .setContentText(subtitle)
                .setContentIntent(openPi)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setColor(0xFF10B981)
                // CRASH-FIX: valid vector icon (icon id 0 crashed OEM builders).
                .addAction(new Notification.Action.Builder(
                        R.drawable.ic_stat_spektr, "Выключить", stopPi
                ).build());

        return nb.build();
    }

    /**
     * Stops everything. MUST only be called from a background thread
     * (bgExecutor). Closes TUN, stops Xray core, shuts down DNS router.
     */
    private void stopVpnInternal() {
        running.set(false);

        TrafficWatchdog wd = this.watchdog;
        this.watchdog = null;
        if (wd != null) {
            try {
                wd.stop();
            } catch (Throwable ignored) {}
        }

        if (PrefsManager.isTorEnabled(this)) {
            try {
                TorManager.get().stop(this);
            } catch (Throwable ignored) {}
        }

        // Stop Xray core first (native stopLoop — background thread only).
        try {
            XrayEngine.get().stopLoopSync();
        } catch (Throwable ignored) {}

        unregisterPhysicalNetworkMonitor();

        ParcelFileDescriptor pfd = this.vpnInterface;
        this.vpnInterface = null;
        if (pfd != null) {
            try {
                pfd.close();
            } catch (IOException ignored) {}
        }

        Thread reader = this.tunReaderThread;
        this.tunReaderThread = null;
        if (reader != null) {
            reader.interrupt();
        }

        SmartParallelRouter rt = this.router;
        this.router = null;
        this.transport = null;
        this.harvester = null;
        if (rt != null) {
            VpnStateBus.get().unbindServiceRouter(rt);
            try {
                rt.shutdown();
            } catch (Throwable ignored) {}
        }

        VpnStateBus.get().updateState(VpnStateBus.VpnState.DISCONNECTED);
        requestTileRefresh();
        SpektrWidgetProvider.updateAll(this);

        try {
            stopForeground(true);
        } catch (Exception ignored) {}
        stopSelf();
    }

    private void requestTileRefresh() {
        try {
            TileService.requestListeningState(this, new ComponentName(this, SpektrTileService.class));
        } catch (Exception ignored) {}
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + "B";
        if (bytes < 1024 * 1024) return String.format(java.util.Locale.ROOT, "%.1fKB", bytes / 1024.0);
        return String.format(java.util.Locale.ROOT, "%.1fMB", bytes / (1024.0 * 1024.0));
    }

    @Override
    public void onRevoke() {
        bgExecutor.execute(this::stopVpnInternal);
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        bgExecutor.execute(this::stopVpnInternal);
        super.onDestroy();
    }
}
