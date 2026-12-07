package com.discorddpi.app

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import com.discorddpi.app.databinding.ActivityMainBinding
import java.util.concurrent.Executors

class MainActivity : ComponentActivity() {

    private lateinit var binding: ActivityMainBinding
    private val ioExec = Executors.newSingleThreadExecutor()
    private val modeKeys = listOf(Strategy.AUTO) + Strategy.values().map { it.key }

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) startVpnService()
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            requestVpnAndStart()
        }

    private val stateListener: (Boolean, String?) -> Unit = { running, error ->
        runOnUiThread {
            updateUi(running)
            if (!running && !error.isNullOrBlank()) {
                Toast.makeText(this, error, Toast.LENGTH_LONG).show()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupSpinner()

        binding.btnToggle.setOnClickListener {
            if (DiscordDpiVpnService.isRunning) stopVpnService() else checkPermissionsAndStart()
        }
        binding.btnOpenDiscord.setOnClickListener { openDiscord() }
        binding.btnTest.setOnClickListener { runTest() }
    }

    override fun onStart() {
        super.onStart()
        DiscordDpiVpnService.addListener(stateListener)
        updateUi(DiscordDpiVpnService.isRunning)
    }

    override fun onStop() {
        DiscordDpiVpnService.removeListener(stateListener)
        super.onStop()
    }

    override fun onDestroy() {
        ioExec.shutdownNow()
        super.onDestroy()
    }

    // ------------------------------------------------------------------ ayarlar

    private fun setupSpinner() {
        val labels = listOf(getString(R.string.mode_auto)) + Strategy.values().map { getString(it.labelRes) }
        binding.spinnerMode.adapter =
            ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        val saved = modeKeys.indexOf(Prefs.mode(this)).let { if (it < 0) 0 else it }
        binding.spinnerMode.setSelection(saved)
        binding.spinnerMode.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                Prefs.setMode(this@MainActivity, modeKeys[pos])
            }

            override fun onNothingSelected(p: AdapterView<*>?) {}
        }
    }

    // ------------------------------------------------------------------ başlat / durdur

    private fun checkPermissionsAndStart() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            requestVpnAndStart()
        }
    }

    private fun requestVpnAndStart() {
        val prepare = VpnService.prepare(this)
        if (prepare != null) vpnPermissionLauncher.launch(prepare) else startVpnService()
    }

    private fun startVpnService() {
        val intent = Intent(this, DiscordDpiVpnService::class.java).setAction(DiscordDpiVpnService.ACTION_START)
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, DiscordDpiVpnService::class.java).setAction(DiscordDpiVpnService.ACTION_STOP)
        startService(intent)
    }

    private fun openDiscord() {
        for (pkg in DiscordDpiVpnService.DISCORD_PACKAGES) {
            val launch = packageManager.getLaunchIntentForPackage(pkg)
            if (launch != null) {
                startActivity(launch)
                return
            }
        }
        Toast.makeText(this, R.string.error_discord_not_installed, Toast.LENGTH_LONG).show()
    }

    // ------------------------------------------------------------------ ağ testi

    private fun runTest() {
        binding.btnTest.isEnabled = false
        binding.tvReport.text = getString(R.string.test_running)
        val netLabel = NetInfo.label(this)
        ioExec.execute {
            val text = try {
                formatReport(netLabel, Prober.run(DnsResolver()))
            } catch (_: Exception) {
                getString(R.string.test_failed)
            }
            runOnUiThread {
                if (!isDestroyed) {
                    binding.tvReport.text = text
                    binding.btnTest.isEnabled = true
                }
            }
        }
    }

    private fun formatReport(net: String, r: Prober.Report): String {
        val none = getString(R.string.rep_none)
        val sb = StringBuilder()
        sb.append(getString(R.string.rep_net, net)).append('\n')
        sb.append(getString(R.string.rep_sysdns, if (r.systemDns.isEmpty()) (r.systemDnsError ?: none) else r.systemDns.joinToString(", "))).append('\n')
        sb.append(getString(R.string.rep_doh, if (r.dohIps.isEmpty()) none else r.dohIps.joinToString(", "))).append('\n')
        if (r.target == null) {
            sb.append('\n').append(getString(R.string.rep_no_target))
            return sb.toString()
        }
        if (!r.tcpOk) {
            sb.append(getString(R.string.rep_tcp_fail, r.tcpError ?: "?")).append("\n\n")
            sb.append(getString(R.string.rep_verdict_ip))
            return sb.toString()
        }
        sb.append(getString(R.string.rep_tcp_ok, r.tcpMs)).append("\n\n")
        sb.append(getString(R.string.rep_tls_head)).append('\n')
        for (res in r.results) {
            sb.append(if (res.ok) "✓ " else "✗ ")
                .append(getString(res.strategy.labelRes))
                .append(" — ").append(res.note)
                .append(" (").append(res.ms).append(" ms)\n")
        }
        sb.append('\n')
        val plainOk = r.results.firstOrNull { it.strategy == Strategy.NONE }?.ok == true
        val best = r.best()
        when {
            plainOk -> sb.append(getString(R.string.rep_verdict_dns_only))
            best != null -> sb.append(getString(R.string.rep_verdict_best, getString(best.labelRes)))
            else -> sb.append(getString(R.string.rep_verdict_nothing))
        }
        return sb.toString()
    }

    // ------------------------------------------------------------------ arayüz

    private fun updateUi(running: Boolean) {
        if (running) {
            binding.tvStatus.text = getString(R.string.status_connected)
            binding.tvDetail.text = DiscordDpiVpnService.detail
            binding.btnToggle.text = getString(R.string.btn_disconnect)
        } else {
            binding.tvStatus.text = getString(R.string.status_disconnected)
            binding.tvDetail.text = ""
            binding.btnToggle.text = getString(R.string.btn_connect)
        }
        binding.btnOpenDiscord.isEnabled = running
        binding.spinnerMode.isEnabled = !running
    }
}
