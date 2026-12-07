package com.discorddpi.app

import java.io.ByteArrayOutputStream
import java.security.SecureRandom

private fun put16(o: ByteArrayOutputStream, v: Int) {
    o.write((v ushr 8) and 0xFF)
    o.write(v and 0xFF)
}

private fun bytes(vararg v: Int) = ByteArray(v.size) { v[it].toByte() }

/** Test için elle üretilmiş, geçerli bir TLS 1.3 ClientHello (SNI içerir). */
object TlsHello {
    fun build(host: String): ByteArray {
        val rnd = SecureRandom()
        fun rb(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }

        val ext = ByteArrayOutputStream()
        fun addExt(type: Int, body: ByteArray) {
            put16(ext, type)
            put16(ext, body.size)
            ext.write(body)
        }

        val name = host.toByteArray(Charsets.US_ASCII)
        val sni = ByteArrayOutputStream().also { o ->
            put16(o, name.size + 3)
            o.write(0)
            put16(o, name.size)
            o.write(name)
        }.toByteArray()

        addExt(0x0000, sni)                                   // server_name
        addExt(0x0017, ByteArray(0))                          // extended_master_secret
        addExt(0xff01, bytes(0x00))                           // renegotiation_info
        addExt(0x000a, bytes(0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18)) // groups
        addExt(0x000b, bytes(0x01, 0x00))                     // ec_point_formats
        addExt(                                               // alpn: h2, http/1.1
            0x0010,
            bytes(0x00, 0x0c, 0x02, 0x68, 0x32, 0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31)
        )
        addExt(                                               // signature_algorithms
            0x000d,
            bytes(
                0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
                0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01
            )
        )
        addExt(0x002b, bytes(0x04, 0x03, 0x04, 0x03, 0x03))   // supported_versions 1.3, 1.2
        addExt(0x002d, bytes(0x01, 0x01))                     // psk_key_exchange_modes
        val ks = ByteArrayOutputStream().also { o ->
            put16(o, 36); put16(o, 0x001d); put16(o, 32); o.write(rb(32))
        }.toByteArray()
        addExt(0x0033, ks)                                    // key_share (x25519)

        val ciphers = intArrayOf(
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
            0xcca9, 0xcca8, 0x009c, 0x009d, 0x002f, 0x0035
        )
        val body = ByteArrayOutputStream()
        put16(body, 0x0303)
        body.write(rb(32))
        body.write(32); body.write(rb(32))                    // session id
        put16(body, ciphers.size * 2)
        for (c in ciphers) put16(body, c)
        body.write(1); body.write(0)                          // compression: null
        val extBytes = ext.toByteArray()
        put16(body, extBytes.size)
        body.write(extBytes)

        val bl = body.size()
        val hs = ByteArrayOutputStream()
        hs.write(0x01)
        hs.write((bl ushr 16) and 0xFF); hs.write((bl ushr 8) and 0xFF); hs.write(bl and 0xFF)
        hs.write(body.toByteArray())

        val rec = ByteArrayOutputStream()
        rec.write(0x16)
        put16(rec, 0x0301)
        put16(rec, hs.size())
        rec.write(hs.toByteArray())
        return rec.toByteArray()
    }
}

/** ClientHello kaydını yönteme göre parçalara ayırır. Her parça ayrı bir TCP yazımıdır. */
object HelloSplitter {
    /** Parçalar arası bekleme; kernelin parçaları birleştirmemesi için. */
    const val PIECE_DELAY_MS = 4L

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    /** SNI ana makine adının [başlangıç, uzunluk] değerini döner; bulunamazsa null. */
    fun findSni(r: ByteArray): IntArray? {
        try {
            if (r.size < 43 || r[0] != 0x16.toByte() || r[5] != 0x01.toByte()) return null
            var p = 5 + 4 + 2 + 32                       // kayıt başlığı + el sıkışma başlığı + sürüm + random
            p += 1 + (r[p].toInt() and 0xFF)             // session id
            p += 2 + u16(r, p)                           // cipher suites
            p += 1 + (r[p].toInt() and 0xFF)             // compression
            val extEnd = minOf(p + 2 + u16(r, p), r.size)
            p += 2
            while (p + 4 <= extEnd) {
                val type = u16(r, p)
                val len = u16(r, p + 2)
                p += 4
                if (type == 0x0000) {
                    if (len < 5) return null
                    val nameLen = u16(r, p + 3)
                    val off = p + 5
                    return if (off + nameLen <= r.size) intArrayOf(off, nameLen) else null
                }
                p += len
            }
        } catch (_: IndexOutOfBoundsException) {
        }
        return null
    }

    private fun split(rec: ByteArray, at: Int): List<ByteArray> =
        if (at <= 0 || at >= rec.size) listOf(rec)
        else listOf(rec.copyOfRange(0, at), rec.copyOfRange(at, rec.size))

    /** rec[from, from+len) yükünü, rec'in kayıt başlığıyla yeni bir TLS kaydına sarar. */
    private fun record(rec: ByteArray, from: Int, len: Int): ByteArray {
        val out = ByteArray(5 + len)
        out[0] = rec[0]; out[1] = rec[1]; out[2] = rec[2]
        out[3] = (len ushr 8).toByte(); out[4] = len.toByte()
        System.arraycopy(rec, from, out, 5, len)
        return out
    }

    private fun planSni(rec: ByteArray): List<ByteArray> {
        val s = findSni(rec) ?: return split(rec, 2)
        return split(rec, s[0] + maxOf(1, s[1] / 2))
    }

    private fun planTlsRec(rec: ByteArray): List<ByteArray> {
        val s = findSni(rec) ?: return split(rec, 2)
        val at = s[0] + maxOf(1, s[1] / 2)
        val cut = at - 5
        if (cut < 1 || at >= rec.size) return split(rec, at)
        return listOf(record(rec, 5, cut), record(rec, 5 + cut, rec.size - 5 - cut))
    }

    /** [rec] tam olarak bir TLS kaydı (5 bayt başlık + yük) olmalıdır. */
    fun plan(rec: ByteArray, strategy: Strategy): List<ByteArray> = when (strategy) {
        Strategy.NONE -> listOf(rec)
        Strategy.SPLIT_HEAD -> split(rec, 2)
        Strategy.SPLIT_SNI -> planSni(rec)
        Strategy.TLSREC_SNI -> planTlsRec(rec)
    }
}
