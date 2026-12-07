package com.discorddpi.app

import android.content.Context

object Prefs {
    private fun sp(c: Context) = c.getSharedPreferences("dpi_prefs", Context.MODE_PRIVATE)

    fun mode(c: Context): String = sp(c).getString("mode", Strategy.AUTO) ?: Strategy.AUTO

    fun setMode(c: Context, v: String) {
        sp(c).edit().putString("mode", v).apply()
    }

    fun lastAuto(c: Context): Strategy? = Strategy.fromKey(sp(c).getString("last_auto", null))

    fun setLastAuto(c: Context, s: Strategy) {
        sp(c).edit().putString("last_auto", s.key).apply()
    }
}
