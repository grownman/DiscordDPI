package com.discorddpi.app

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat

/** Hızlı Ayarlar'dan tek dokunuşla aç/kapa. */
class DiscordTile : TileService() {

    private val main = Handler(Looper.getMainLooper())
    private val listener: (Boolean, String?) -> Unit = { _, _ -> main.post { refresh() } }

    override fun onStartListening() {
        DiscordDpiVpnService.addListener(listener)
        refresh()
    }

    override fun onStopListening() {
        DiscordDpiVpnService.removeListener(listener)
    }

    private fun refresh() {
        val t = qsTile ?: return
        t.state = if (DiscordDpiVpnService.isRunning) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        t.label = getString(R.string.app_name)
        t.updateTile()
    }

    override fun onClick() {
        val svc = Intent(this, DiscordDpiVpnService::class.java)
        if (DiscordDpiVpnService.isRunning) {
            startService(svc.setAction(DiscordDpiVpnService.ACTION_STOP))
            return
        }
        // VPN izni henüz verilmediyse uygulamayı açıp izin penceresini orada göster.
        if (VpnService.prepare(this) != null) {
            openApp()
            return
        }
        try {
            ContextCompat.startForegroundService(this, svc.setAction(DiscordDpiVpnService.ACTION_START))
        } catch (_: Exception) {
            openApp()
        }
    }

    private fun openApp() {
        val i = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(i)
        }
    }
}
