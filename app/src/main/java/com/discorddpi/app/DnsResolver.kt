package com.discorddpi.app

import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.ConcurrentHashMap

/**
 * DNS-over-HTTPS (RFC 8484, POST). Uç noktalar IP adresi olduğu için bootstrap DNS gerekmez.
 *  - TTL'e göre önbellek
 *  - AAAA sorgularına boş cevap (motor IPv6 taşımaz)
 *  - Hata olursa uygulamayı bekletmeden SERVFAIL
 *  - disconnect() çağrılmaz: akışlar kapatılınca soket havuzda kalır, TLS el sıkışması tekrarlanmaz
 */
class DnsResolver {

    private val endpoints = listOf(
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
        "https://9.9.9.9/dns-query"
    )

    @Volatile
    private var preferred = 0

    private class Entry(val reply: ByteArray, val expiresAt: Long)

    private val cache = ConcurrentHashMap<String, Entry>()

    /** Android'den gelen ham DNS sorgusuna cevap üretir. Her zaman cevap döner (null yalnızca çöp girdide). */
    fun resolve(query: ByteArray): ByteArray? {
        if (query.size < 12) return null
        val qEnd = DnsWire.questionEnd(query)
        if (qEnd < 0) return DnsWire.syntheticReply(query, 1)          // FORMERR
        if (DnsWire.qdCount(query) != 1) return fetch(query) ?: DnsWire.syntheticReply(query, 2)

        if (DnsWire.qType(query, qEnd) == 28) return DnsWire.syntheticReply(query, 0) // AAAA: boş

        val key = String(query, 12, qEnd - 12, Charsets.ISO_8859_1)
        val now = System.currentTimeMillis()
        val hit = cache[key]
        if (hit != null && hit.expiresAt > now) {
            val r = hit.reply.copyOf()
            r[0] = query[0]; r[1] = query[1]                            // sorgunun ID'si
            return r
        }

        val reply = fetch(query) ?: return DnsWire.syntheticReply(query, 2)
        val rcode = reply[3].toInt() and 0x0F
        if (rcode == 0 || rcode == 3) {
            val t = DnsWire.minTtl(reply)
            val ttl = if (t < 0) 20 else t.coerceIn(20, 300)
            if (cache.size > 1000) cache.clear()
            cache[key] = Entry(reply, now + ttl * 1000L)
        }
        return reply
    }

    /** Test için: ana makinenin A kayıtları (DoH üzerinden, önbelleksiz). */
    fun lookupA(host: String): List<String> {
        val r = fetch(DnsWire.buildQuery(host, 1)) ?: return emptyList()
        return DnsWire.parseA(r)
    }

    fun fetch(query: ByteArray): ByteArray? {
        val n = endpoints.size
        val start = preferred
        for (i in 0 until n) {
            val idx = (start + i) % n
            val r = post(endpoints[idx], query)
            if (r != null) {
                preferred = idx
                return r
            }
        }
        return null
    }

    private fun post(endpoint: String, q: ByteArray): ByteArray? = try {
        val c = URL(endpoint).openConnection() as HttpURLConnection
        c.requestMethod = "POST"
        c.connectTimeout = 2500
        c.readTimeout = 3000
        c.doOutput = true
        c.useCaches = false
        c.setRequestProperty("Content-Type", "application/dns-message")
        c.setRequestProperty("Accept", "application/dns-message")
        c.setFixedLengthStreamingMode(q.size)
        c.outputStream.use { it.write(q) }
        if (c.responseCode == 200) {
            val body = c.inputStream.use { it.readBytes() }
            if (body.size >= 12) body else null
        } else {
            c.errorStream?.close()
            null
        }
    } catch (_: Exception) {
        null
    }
}
