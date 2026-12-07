package com.discorddpi.app

import java.io.ByteArrayOutputStream

/** Minimal DNS wire-format yardımcıları (RFC 1035). */
object DnsWire {
    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    /** İsmi atlar ve sonraki offset'i döner; hatada -1. */
    private fun skipName(m: ByteArray, start: Int): Int {
        var p = start
        while (true) {
            if (p >= m.size) return -1
            val len = m[p].toInt() and 0xFF
            if (len == 0) return p + 1
            if ((len and 0xC0) == 0xC0) return if (p + 2 <= m.size) p + 2 else -1
            p += 1 + len
        }
    }

    fun qdCount(m: ByteArray): Int = if (m.size >= 12) u16(m, 4) else 0

    /** Soru bölümünün bittiği offset; hatada -1. */
    fun questionEnd(m: ByteArray): Int {
        if (m.size < 12) return -1
        var p = 12
        repeat(u16(m, 4)) {
            p = skipName(m, p)
            if (p < 0) return -1
            p += 4
            if (p > m.size) return -1
        }
        return p
    }

    /** Tek soruluk mesajda sorgu türü (A=1, AAAA=28). */
    fun qType(m: ByteArray, qEnd: Int): Int = u16(m, qEnd - 4)

    /** Cevap/yetki kayıtlarındaki en küçük TTL (saniye); yoksa -1. */
    fun minTtl(m: ByteArray): Int {
        val qEnd = questionEnd(m)
        if (qEnd < 0) return -1
        var p = qEnd
        var min = Int.MAX_VALUE
        repeat(u16(m, 6) + u16(m, 8)) {
            p = skipName(m, p)
            if (p < 0 || p + 10 > m.size) return if (min == Int.MAX_VALUE) -1 else min
            val type = u16(m, p)
            val ttl = (u16(m, p + 4) shl 16) or u16(m, p + 6)
            val rdLen = u16(m, p + 8)
            p += 10 + rdLen
            if (type != 41 && ttl >= 0 && ttl < min) min = ttl
        }
        return if (min == Int.MAX_VALUE) -1 else min
    }

    fun parseA(m: ByteArray): List<String> {
        val out = ArrayList<String>()
        val qEnd = questionEnd(m)
        if (qEnd < 0) return out
        var p = qEnd
        repeat(u16(m, 6)) {
            p = skipName(m, p)
            if (p < 0 || p + 10 > m.size) return out
            val type = u16(m, p)
            val rdLen = u16(m, p + 8)
            val d = p + 10
            if (type == 1 && rdLen == 4 && d + 4 <= m.size) {
                out.add("${m[d].toInt() and 0xFF}.${m[d + 1].toInt() and 0xFF}.${m[d + 2].toInt() and 0xFF}.${m[d + 3].toInt() and 0xFF}")
            }
            p = d + rdLen
        }
        return out
    }

    fun buildQuery(host: String, type: Int): ByteArray {
        val o = ByteArrayOutputStream()
        val id = (Math.random() * 65535).toInt()
        o.write(id ushr 8); o.write(id and 0xFF)
        o.write(0x01); o.write(0x00)                  // RD
        o.write(0); o.write(1)                        // QDCOUNT
        for (i in 0 until 6) o.write(0)               // AN/NS/AR
        for (label in host.split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            o.write(b.size); o.write(b)
        }
        o.write(0)
        o.write(type ushr 8); o.write(type and 0xFF)
        o.write(0); o.write(1)                        // IN
        return o.toByteArray()
    }

    /** Sorguya dayalı, cevapsız yanıt: rcode 0 = boş NOERROR, 2 = SERVFAIL. */
    fun syntheticReply(query: ByteArray, rcode: Int): ByteArray {
        val qEnd = questionEnd(query)
        if (qEnd < 0 || u16(query, 4) != 1) {
            val r = ByteArray(12)
            r[0] = query[0]; r[1] = query[1]
            r[2] = 0x81.toByte(); r[3] = (0x80 or rcode).toByte()
            return r
        }
        val r = query.copyOf(qEnd)
        r[2] = 0x81.toByte(); r[3] = (0x80 or rcode).toByte()
        for (i in 6..11) r[i] = 0
        return r
    }
}
