package com.discorddpi.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Yerel (cihaz içi) VpnService. Uzak sunucu yoktur; IP adresiniz değişmez.
 * Yalnızca Discord uygulamalarının trafiği bu servise yönlendirilir (addAllowedApplication).
 */
class DiscordDpiVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.discorddpi.app.START"
        const val ACTION_STOP = "com.discorddpi.app.STOP"
        private const val CHANNEL_ID = "discord_dpi_channel"
        private const val NOTIF_ID = 1001

        val DISCORD_PACKAGES = listOf("com.discord", "com.discord.ptb", "com.discord.canary")

        @Volatile
        var isRunning: Boolean = false
            private set

        /** Arayüzde gösterilen kısa durum: ağ + seçilen yöntem. */
        @Volatile
        var detail: String = ""
            private set

        private val listeners = CopyOnWriteArraySet<(Boolean, String?) -> Unit>()

        fun addListener(l: (Boolean, String?) -> Unit) {
            listeners.add(l)
        }

        fun removeListener(l: (Boolean, String?) -> Unit) {
            listeners.remove(l)
        }

        private fun publish(running: Boolean, error: String? = null) {
            isRunning = running
            listeners.forEach { it(running, error) }
        }

        private fun setDetail(d: String) {
            detail = d
            publish(isRunning)
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var engine: TunEngine? = null
    private var resolver: DnsResolver? = null
    private var probeExec: ExecutorService? = null
    private var netCb: ConnectivityManager.NetworkCallback? = null

    @Volatile private var effective: Strategy = Strategy.SPLIT_SNI
    @Volatile private var autoMode = true
    @Volatile private var probing = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            return START_NOT_STICKY
        }

        // startForegroundService() ile başlatıldık: her durumda 5 sn içinde startForeground() şart.
        createNotificationChannel()
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }

        if (isRunning) return START_STICKY
        startTunnel()
        return if (isRunning) START_STICKY else START_NOT_STICKY
    }

    private fun startTunnel() {
        val installed = DISCORD_PACKAGES.filter { pkg ->
            try {
                packageManager.getPackageInfo(pkg, 0)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
        }
        if (installed.isEmpty()) {
            fail(getString(R.string.error_discord_not_installed))
            return
        }

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(1500)
            .setBlocking(true)            // varsayılan non-blocking: okuma döngüsü CPU'yu yakardı
            .addAddress("10.1.10.1", 32)
            .addRoute("0.0.0.0", 0)       // IPv6 bilinçli olarak eklenmedi: motor IPv6 taşımaz
            .addDnsServer("10.1.10.2")

        var added = 0
        for (pkg in installed) {
            try {
                builder.addAllowedApplication(pkg)
                added++
            } catch (_: PackageManager.NameNotFoundException) {
            }
        }
        if (added == 0) { // eklenemediyse VPN TÜM uygulamaları yakalardı; asla devam etme
            fail(getString(R.string.error_discord_not_installed))
            return
        }

        val pfd = try { builder.establish() } catch (_: Exception) { null }
        if (pfd == null) {
            fail(getString(R.string.error_vpn_denied))
            return
        }

        val fixed = Strategy.fromKey(Prefs.mode(this))
        autoMode = fixed == null
        effective = fixed ?: (Prefs.lastAuto(this) ?: Strategy.SPLIT_SNI)

        val r = DnsResolver()
        resolver = r
        vpnInterface = pfd
        engine = TunEngine(pfd, this, r) { effective }.also { it.start() }

        publish(true)
        refreshDetail(null)

        if (autoMode) {
            probeExec = Executors.newSingleThreadExecutor()
            registerNetCallback()   // kayıt anında onAvailable çağrılır: ilk test de buradan başlar
        }
    }

    // ---------------------------------------------------------------- otomatik yöntem seçimi

    private fun registerNetCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                runAutoProbe()
            }
        }
        netCb = cb
        try {
            cm.registerDefaultNetworkCallback(cb)
        } catch (_: Exception) {
            netCb = null
        }
    }

    private fun runAutoProbe() {
        val ex = probeExec ?: return
        val r = resolver ?: return
        if (probing) return
        probing = true
        try {
            ex.execute {
                try {
                    doProbe(r)
                } catch (_: Throwable) {
                } finally {
                    probing = false
                }
            }
        } catch (_: Exception) {
            probing = false
        }
    }

    private fun doProbe(r: DnsResolver) {
        refreshDetail(getString(R.string.detail_testing))
        val report = Prober.run(r, { s -> protect(s) })
        if (!isRunning) return
        val best = report.best()
        if (best != null) {
            effective = best
            Prefs.setLastAuto(this, best)
            refreshDetail(null)
        } else {
            refreshDetail(getString(R.string.detail_none_worked))
        }
    }

    private fun refreshDetail(extra: String?) {
        val sb = StringBuilder()
        sb.append(NetInfo.label(this))
        sb.append(" · ").append(getString(R.string.label_method)).append(": ")
        sb.append(getString(effective.labelRes))
        if (autoMode) sb.append(" (").append(getString(R.string.label_auto)).append(")")
        if (!extra.isNullOrBlank()) sb.append("\n").append(extra)
        setDetail(sb.toString())
    }

    // ---------------------------------------------------------------- durdurma

    private fun fail(message: String) {
        publish(false, message)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopTunnel() {
        netCb?.let { cb ->
            try {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
            } catch (_: Exception) {
            }
        }
        netCb = null
        probeExec?.shutdownNow()
        probeExec = null
        engine?.stop()
        engine = null
        try { vpnInterface?.close() } catch (_: Exception) { }
        vpnInterface = null
        resolver = null
        detail = ""
        publish(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    // ---------------------------------------------------------------- bildirim

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.notif_channel_name), NotificationManager.IMPORTANCE_LOW)
        )
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, DiscordDpiVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopAction = Notification.Action.Builder(
            Icon.createWithResource(this, R.drawable.ic_tile),
            getString(R.string.notif_action_stop),
            stopIntent
        ).build()
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text))
            .setContentIntent(openIntent)
            .addAction(stopAction)
            .setOngoing(true)
            .build()
    }
}
