package com.discorddpi.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager

object NetInfo {
    /** "Mobil veri (Turkcell)", "Wi-Fi" gibi kısa bir etiket. İzin gerektirmez. */
    fun label(ctx: Context): String {
        val none = ctx.getString(R.string.net_none)
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return none
        val net = cm.activeNetwork ?: return none
        val caps = cm.getNetworkCapabilities(net) ?: return none
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> ctx.getString(R.string.net_wifi)
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                val op = ctx.getSystemService(TelephonyManager::class.java)?.networkOperatorName
                ctx.getString(R.string.net_cell) + if (!op.isNullOrBlank()) " ($op)" else ""
            }
            else -> ctx.getString(R.string.net_other)
        }
    }
}
