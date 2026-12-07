package com.discorddpi.app

import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Bulunulan ağda (Wi-Fi / Turkcell / Vodafone / Türk Telekom ...) hangi yöntemin çalıştığını ölçer.
 * discord.com'un gerçek IP'sine, SNI=discord.com olan elle üretilmiş bir ClientHello gönderir;
 * sunucudan ServerHello (0x16) gelirse yöntem o ağda engeli geçiyor demektir.
 */
object Prober {

    class Result(val strategy: Strategy, val ok: Boolean, val ms: Long, val note: String)

    class Report(
        val systemDns: List<String>,
        val systemDnsError: String?,
        val dohIps: List<String>,
        val target: String?,
        val tcpOk: Boolean,
        val tcpMs: Long,
        val tcpError: String?,
        val results: List<Result>
    ) {
        /** En az müdahaleli çalışan yöntem. */
        fun best(): Strategy? = results.firstOrNull { it.ok }?.strategy
    }

    fun run(dns: DnsResolver, protect: ((Socket) -> Unit)? = null, host: String = "discord.com"): Report {
        var sysIps: List<String> = emptyList()
        var sysErr: String? = null
        try {
            sysIps = InetAddress.getAllByName(host)
                .filterIsInstance<Inet4Address>()
                .map { it.hostAddress ?: "" }
        } catch (e: Exception) {
            sysErr = e.javaClass.simpleName
        }

        val doh = dns.lookupA(host)
        val target = doh.firstOrNull() ?: sysIps.firstOrNull()
        if (target == null) {
            return Report(sysIps, sysErr, doh, null, false, 0, "dns", emptyList())
        }

        var tcpOk = false
        var tcpErr: String? = null
        val t0 = System.currentTimeMillis()
        try {
            Socket().use { s ->
                protect?.invoke(s)
                s.connect(InetSocketAddress(target, 443), 3000)
            }
            tcpOk = true
        } catch (e: Exception) {
            tcpErr = e.javaClass.simpleName
        }
        val tcpMs = System.currentTimeMillis() - t0
        if (!tcpOk) {
            return Report(sysIps, sysErr, doh, target, false, tcpMs, tcpErr, emptyList())
        }

        val order = Strategy.probeOrder
        val pool = Executors.newFixedThreadPool(order.size)
        val futures = order.map { st -> pool.submit(Callable { probeOne(target, host, st, protect) }) }
        val results = order.zip(futures).map { (st, f) ->
            try {
                f.get(10, TimeUnit.SECONDS)
            } catch (_: Exception) {
                Result(st, false, 10_000, "timeout")
            }
        }
        pool.shutdownNow()
        return Report(sysIps, sysErr, doh, target, true, tcpMs, null, results)
    }

    private fun probeOne(ip: String, host: String, st: Strategy, protect: ((Socket) -> Unit)?): Result {
        val t0 = System.currentTimeMillis()
        val s = Socket()
        return try {
            protect?.invoke(s)
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(ip, 443), 3000)
            s.soTimeout = 3500
            val out = s.getOutputStream()
            val pieces = HelloSplitter.plan(TlsHello.build(host), st)
            for ((i, piece) in pieces.withIndex()) {
                if (i > 0) Thread.sleep(HelloSplitter.PIECE_DELAY_MS)
                out.write(piece)
                out.flush()
            }
            val b = s.getInputStream().read()
            val ms = System.currentTimeMillis() - t0
            when {
                b == 0x16 -> Result(st, true, ms, "ServerHello")
                b == 0x15 -> Result(st, false, ms, "TLS alert")
                b < 0 -> Result(st, false, ms, "closed")
                else -> Result(st, false, ms, "unexpected")
            }
        } catch (_: SocketTimeoutException) {
            Result(st, false, System.currentTimeMillis() - t0, "timeout")
        } catch (e: Exception) {
            Result(st, false, System.currentTimeMillis() - t0, (e.message ?: e.javaClass.simpleName).take(32))
        } finally {
            try { s.close() } catch (_: Exception) { }
        }
    }
}
