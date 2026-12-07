package com.discorddpi.app

import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

private const val MASK = 0xFFFFFFFFL
private const val MSS = 1360
private const val RTO_MS = 500L
private const val MAX_RETRIES = 12
private val EMPTY = ByteArray(0)
private val FIN_MARKER = ByteArray(0)

/** 32 bitlik dizi numaraları için işaretli fark (a - b). */
private fun seqDiff(a: Long, b: Long): Int = (a - b).toInt()

/**
 * TUN arayüzünden gelen IPv4 paketlerini okuyup:
 *  - UDP/53 sorgularını DoH ile cevaplar,
 *  - diğer UDP'yi (ör. Discord ses) korumalı soketle iletir,
 *  - TCP bağlantılarını cihaz içinde sonlandırıp gerçek sunucuya yeni bir bağlantı açar
 *    ve ilk TLS ClientHello'yu seçilen [Strategy]'ye göre parçalar.
 *
 * Tasarım notları:
 *  - Bağlantı başına bir "yazıcı" thread (sıra garantisi) ve bir "okuyucu" thread vardır.
 *  - İstemciye giden veride istemcinin pencere boyutuna uyulur; ACK gelmeyen segmentler yeniden gönderilir.
 *  - İstemciden gelen veride pencere, kuyruktaki bayt sayısına göre küçülür (bellek şişmesin).
 *  - IPv6 taşınmaz; Builder'a IPv6 adres/rota eklenmemelidir.
 */
class TunEngine(
    private val tunFd: ParcelFileDescriptor,
    private val vpn: VpnService,
    private val dns: DnsResolver,
    private val strategy: () -> Strategy
) {

    private data class FlowKey(val srcIp: Int, val srcPort: Int, val dstIp: Int, val dstPort: Int)

    private class Seg(val seq: Long, val data: ByteArray, @Volatile var sentAt: Long) {
        var retries = 0
    }

    private class TcpSession(
        val key: FlowKey,
        val clientIsn: Long,
        val serverIsn: Long,
        val channel: SocketChannel
    ) {
        /** İstemciden beklenen sonraki bayt (bizim ACK numaramız). */
        @Volatile var clientSeq: Long = (clientIsn + 1) and MASK
        /** Bizim göndereceğimiz sonraki bayt (snd_nxt). */
        @Volatile var serverSeq: Long = (serverIsn + 1) and MASK
        /** ACK'lenmemiş en eski bayt. lock ile korunur. */
        var sndUna: Long = (serverIsn + 1) and MASK
        @Volatile var peerWnd: Int = 65535

        val lock = ReentrantLock()
        val cond = lock.newCondition()
        val unacked = java.util.ArrayDeque<Seg>()

        /** İstemciden gelip sunucuya yazılmayı bekleyen veri. */
        val outQueue = LinkedBlockingQueue<ByteArray>()
        val queued = AtomicInteger(0)

        @Volatile var clientFin = false
        @Volatile var serverFin = false
        @Volatile var closed = false
        @Volatile var finishAt = 0L
        @Volatile var lastActive = System.currentTimeMillis()
    }

    private class UdpSession(val key: FlowKey, val channel: DatagramChannel) {
        @Volatile var lastActive = System.currentTimeMillis()
    }

    @Volatile
    private var running = false

    private val executor = Executors.newCachedThreadPool { r -> Thread(r, "dpi").apply { isDaemon = true } }
    private val tunIn = FileInputStream(tunFd.fileDescriptor)
    private val tunOut = FileOutputStream(tunFd.fileDescriptor)
    private val writeLock = Any()

    private val tcp = ConcurrentHashMap<FlowKey, TcpSession>()
    private val udp = ConcurrentHashMap<FlowKey, UdpSession>()
    private val pending = ConcurrentHashMap.newKeySet<FlowKey>()

    // ------------------------------------------------------------------ yaşam döngüsü

    fun start() {
        running = true
        spawn { readLoop() }
        spawn { timerLoop() }
    }

    fun stop() {
        running = false
        for (s in tcp.values.toList()) closeTcp(s, false)
        tcp.clear()
        for (u in udp.values.toList()) {
            try { u.channel.close() } catch (_: Exception) { }
        }
        udp.clear()
        executor.shutdownNow()
    }

    /** Yakalanmamış istisna Android'de uygulamayı çökertir; her görev sarmalanır. */
    private fun spawn(block: () -> Unit) {
        try {
            executor.execute {
                try { block() } catch (_: Throwable) { }
            }
        } catch (_: Exception) {
        }
    }

    // ------------------------------------------------------------------ TUN okuma

    private fun readLoop() {
        val buf = ByteArray(32768)
        while (running) {
            val len = try { tunIn.read(buf) } catch (_: Exception) { break }
            if (len < 0) break
            if (len == 0) { // non-blocking fd'ye karşı emniyet: CPU'yu yakma
                try { Thread.sleep(10) } catch (_: InterruptedException) { break }
                continue
            }
            if (len < 20) continue
            try {
                handlePacket(buf, len)
            } catch (_: Exception) {
                // tek bir bozuk paket motoru durdurmasın
            }
        }
    }

    private fun handlePacket(b: ByteArray, len: Int) {
        if (((b[0].toInt() ushr 4) and 0x0F) != 4) return // IPv6 vb. düşer
        val ihl = (b[0].toInt() and 0x0F) * 4
        val total = r16(b, 2)
        if (ihl < 20 || total > len || total < ihl) return
        if ((r16(b, 6) and 0x3FFF) != 0) return           // parçalanmış IP desteklenmez
        val proto = b[9].toInt() and 0xFF
        val src = rInt(b, 12)
        val dst = rInt(b, 16)
        when (proto) {
            17 -> handleUdp(b, ihl, total, src, dst)
            6 -> handleTcp(b, ihl, total, src, dst)
        }
    }

    // ------------------------------------------------------------------ UDP

    private fun handleUdp(p: ByteArray, ihl: Int, total: Int, srcIp: Int, dstIp: Int) {
        if (total < ihl + 8) return
        val srcPort = r16(p, ihl)
        val dstPort = r16(p, ihl + 2)
        val payloadLen = total - ihl - 8
        if (payloadLen < 0) return
        val payload = p.copyOfRange(ihl + 8, ihl + 8 + payloadLen)

        if (dstPort == 53) {
            spawn {
                val reply = dns.resolve(payload) ?: return@spawn
                writePacket(buildUdp(dstIp, dstPort, srcIp, srcPort, reply))
            }
            return
        }

        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)
        var s = udp[key]
        if (s == null) {
            val ch = DatagramChannel.open()
            try {
                vpn.protect(ch.socket())
                ch.connect(InetSocketAddress(ipToAddr(dstIp), dstPort))
            } catch (_: Exception) {
                try { ch.close() } catch (_: Exception) { }
                return
            }
            val created = UdpSession(key, ch)
            val prev = udp.putIfAbsent(key, created)
            if (prev != null) {
                try { ch.close() } catch (_: Exception) { }
                s = prev
            } else {
                s = created
                spawn { udpPump(created) }
            }
        }
        s.lastActive = System.currentTimeMillis()
        try {
            s.channel.write(ByteBuffer.wrap(payload))
        } catch (_: Exception) {
            udp.remove(key, s)
            try { s.channel.close() } catch (_: Exception) { }
        }
    }

    private fun udpPump(u: UdpSession) {
        val buf = ByteBuffer.allocate(4096)
        try {
            while (running && u.channel.isOpen) {
                buf.clear()
                val n = u.channel.read(buf)
                if (n <= 0) continue
                u.lastActive = System.currentTimeMillis()
                buf.flip()
                val data = ByteArray(n)
                buf.get(data)
                writePacket(buildUdp(u.key.dstIp, u.key.dstPort, u.key.srcIp, u.key.srcPort, data))
            }
        } catch (_: Exception) {
        }
        udp.remove(u.key, u)
        try { u.channel.close() } catch (_: Exception) { }
    }

    // ------------------------------------------------------------------ TCP: istemci -> biz

    private fun handleTcp(p: ByteArray, ihl: Int, total: Int, srcIp: Int, dstIp: Int) {
        if (total < ihl + 20) return
        val srcPort = r16(p, ihl)
        val dstPort = r16(p, ihl + 2)
        val seqNum = rU32(p, ihl + 4)
        val ackNum = rU32(p, ihl + 8)
        val hdr = ((p[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        if (hdr < 20 || ihl + hdr > total) return
        val flags = p[ihl + 13].toInt() and 0xFF
        val window = r16(p, ihl + 14)
        val fin = (flags and 0x01) != 0
        val syn = (flags and 0x02) != 0
        val rst = (flags and 0x04) != 0
        val ack = (flags and 0x10) != 0
        val dataOff = ihl + hdr
        val dataLen = total - dataOff
        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)

        if (rst) {
            tcp.remove(key)?.let { closeTcp(it, false) }
            return
        }
        if (syn && !ack) {
            handleSyn(key, seqNum)
            return
        }

        val s = tcp[key]
        if (s == null) {
            // Bilinmeyen akışta veri/FIN gelirse RST ile istemciyi bekletmeden düşür.
            if (dataLen > 0 || fin) {
                if (ack) sendRst(key, ackNum, 0L, 0x04)
                else sendRst(key, 0L, (seqNum + dataLen + (if (fin) 1 else 0)) and MASK, 0x14)
            }
            return
        }
        s.lastActive = System.currentTimeMillis()
        if (ack) onAck(s, ackNum, window)
        if (dataLen <= 0 && !fin) return

        var off = dataOff
        var n = dataLen
        val d = seqDiff(seqNum, s.clientSeq)
        if (d > 0) { // sıra dışı: tekrar iletim için dup-ACK
            sendAck(s)
            return
        }
        if (d < 0) { // eski/çakışan veri
            val dup = -d
            if (dup >= n + (if (fin) 1 else 0)) {
                sendAck(s)
                return
            }
            off += dup
            n -= dup
        }

        if (n > 0) {
            val payload = p.copyOfRange(off, off + n)
            s.clientSeq = (s.clientSeq + n) and MASK
            s.queued.addAndGet(n)
            s.outQueue.put(payload)
        }
        if (fin && !s.clientFin) {
            s.clientFin = true
            s.clientSeq = (s.clientSeq + 1) and MASK
            s.outQueue.put(FIN_MARKER)
        }
        sendAck(s)
        if (fin) maybeFinish(s)
    }

    private fun handleSyn(key: FlowKey, seqNum: Long) {
        val existing = tcp[key]
        if (existing != null) {
            if (existing.clientIsn == seqNum) { // SYN tekrarı: SYN-ACK'i yeniden gönder
                sendSynAck(existing)
                return
            }
            tcp.remove(key)
            closeTcp(existing, false)
        }
        if (!pending.add(key)) return // zaten bağlanıyoruz; tekrar eden SYN'i yoksay

        spawn {
            val ch = SocketChannel.open()
            try {
                vpn.protect(ch.socket())
                ch.socket().tcpNoDelay = true
                ch.socket().connect(InetSocketAddress(ipToAddr(key.dstIp), key.dstPort), 6000)
            } catch (_: Exception) {
                pending.remove(key)
                try { ch.close() } catch (_: Exception) { }
                sendRst(key, 0L, (seqNum + 1) and MASK, 0x14)
                return@spawn
            }
            pending.remove(key)
            if (!running) {
                try { ch.close() } catch (_: Exception) { }
                return@spawn
            }
            val s = TcpSession(key, seqNum, Random.nextInt(100_000, 900_000_000).toLong(), ch)
            tcp[key] = s
            sendSynAck(s)
            spawn { writerLoop(s) }
            pump(s)
        }
    }

    // ------------------------------------------------------------------ TCP: biz -> sunucu (sıralı yazıcı)

    private fun writerLoop(s: TcpSession) {
        val first = ByteArrayOutputStream()
        var firstAt = 0L
        var passthrough = false
        try {
            while (running && !s.closed) {
                val chunk = s.outQueue.poll(300, TimeUnit.MILLISECONDS)
                if (chunk == null) {
                    // ClientHello'nun devamı gelmediyse bekleme: olduğu gibi gönder
                    if (!passthrough && first.size() > 0 && System.currentTimeMillis() - firstAt > 1500) {
                        sendFirst(s, first.toByteArray(), false)
                        first.reset()
                        passthrough = true
                    }
                    continue
                }
                if (chunk === FIN_MARKER) {
                    if (!passthrough && first.size() > 0) {
                        sendFirst(s, first.toByteArray(), false)
                        first.reset()
                    }
                    passthrough = true
                    try { s.channel.shutdownOutput() } catch (_: Exception) { }
                    continue
                }
                if (passthrough) {
                    writeFull(s.channel, chunk, 0, chunk.size)
                    release(s, chunk.size)
                    continue
                }

                if (first.size() == 0) firstAt = System.currentTimeMillis()
                first.write(chunk)
                val b = first.toByteArray()
                if (b[0] != 0x16.toByte()) { // TLS el sıkışması değil
                    sendFirst(s, b, false)
                    first.reset()
                    passthrough = true
                    continue
                }
                if (b.size < 5) continue
                val total = 5 + (((b[3].toInt() and 0xFF) shl 8) or (b[4].toInt() and 0xFF))
                if (total > 16384 + 5 + 256) { // saçma uzunluk
                    sendFirst(s, b, false)
                    first.reset()
                    passthrough = true
                    continue
                }
                if (b.size < total) continue   // ilk kaydın tamamı gelsin
                sendFirst(s, b, true)
                first.reset()
                passthrough = true
            }
        } catch (_: Exception) {
            closeTcp(s, true)
        }
    }

    /** İlk akışı (ClientHello olabilir) yönteme göre parçalayarak sunucuya yazar. */
    private fun sendFirst(s: TcpSession, b: ByteArray, tls: Boolean) {
        if (tls && b.size > 5 && b[5] == 0x01.toByte()) {
            val total = 5 + (((b[3].toInt() and 0xFF) shl 8) or (b[4].toInt() and 0xFF))
            val hello = b.copyOf(minOf(total, b.size))
            val pieces = HelloSplitter.plan(hello, strategy())
            for ((i, piece) in pieces.withIndex()) {
                if (i > 0) Thread.sleep(HelloSplitter.PIECE_DELAY_MS)
                writeFull(s.channel, piece, 0, piece.size)
            }
            if (b.size > hello.size) writeFull(s.channel, b, hello.size, b.size - hello.size)
        } else {
            writeFull(s.channel, b, 0, b.size)
        }
        release(s, b.size)
    }

    private fun writeFull(ch: SocketChannel, data: ByteArray, off: Int, len: Int) {
        val bb = ByteBuffer.wrap(data, off, len)
        while (bb.hasRemaining()) ch.write(bb)
    }

    private fun release(s: TcpSession, n: Int) {
        val before = s.queued.getAndAdd(-n)
        if (before > 49152) sendAck(s) // pencere küçüktü, açıldığını bildir
    }

    // ------------------------------------------------------------------ TCP: sunucu -> istemci

    private fun pump(s: TcpSession) {
        val buf = ByteBuffer.allocate(16384)
        try {
            while (running && !s.closed) {
                buf.clear()
                val n = s.channel.read(buf)
                if (n < 0) {
                    sendFin(s)
                    return
                }
                if (n == 0) continue
                val arr = buf.array()
                var off = 0
                while (off < n) {
                    val len = minOf(MSS, n - off)
                    if (!waitWindow(s, len)) return
                    val data = arr.copyOfRange(off, off + len)
                    val seq = s.lock.withLock {
                        val q = s.serverSeq
                        s.serverSeq = (q + len) and MASK
                        s.unacked.addLast(Seg(q, data, System.currentTimeMillis()))
                        q
                    }
                    writePacket(
                        buildTcp(
                            s.key.dstIp, s.key.dstPort, s.key.srcIp, s.key.srcPort,
                            seq, s.clientSeq, 0x18, window(s), data
                        )
                    )
                    s.lastActive = System.currentTimeMillis()
                    off += len
                }
            }
        } catch (_: Exception) {
            closeTcp(s, true)
        }
    }

    /** İstemcinin alma penceresinde yer açılana kadar bekler. */
    private fun waitWindow(s: TcpSession, len: Int): Boolean {
        var waits = 0
        s.lock.withLock {
            while (running && !s.closed) {
                val inflight = seqDiff(s.serverSeq, s.sndUna)
                if (inflight + len <= maxOf(s.peerWnd, 1)) return true
                if (inflight <= 0 && waits >= 10) return true // sıfır pencere: yoklama
                s.cond.await(100, TimeUnit.MILLISECONDS)
                waits++
            }
        }
        return false
    }

    private fun onAck(s: TcpSession, ackNum: Long, wnd: Int) {
        s.lock.withLock {
            val adv = seqDiff(ackNum, s.sndUna)
            val inflight = seqDiff(s.serverSeq, s.sndUna)
            if (adv in 0..inflight) {
                s.peerWnd = wnd
                if (adv > 0) {
                    s.sndUna = ackNum
                    while (true) {
                        val f = s.unacked.peekFirst() ?: break
                        val end = (f.seq + f.data.size) and MASK
                        if (seqDiff(end, ackNum) <= 0) s.unacked.pollFirst() else break
                    }
                }
                s.cond.signalAll()
            }
        }
    }

    private fun sendFin(s: TcpSession) {
        if (s.serverFin) return
        s.serverFin = true
        val seq = s.lock.withLock {
            val q = s.serverSeq
            s.serverSeq = (q + 1) and MASK
            q
        }
        writePacket(
            buildTcp(s.key.dstIp, s.key.dstPort, s.key.srcIp, s.key.srcPort, seq, s.clientSeq, 0x11, window(s), EMPTY)
        )
        maybeFinish(s)
    }

    private fun maybeFinish(s: TcpSession) {
        if (s.clientFin && s.serverFin && s.finishAt == 0L) {
            s.finishAt = System.currentTimeMillis() + 2500 // son ACK/yeniden iletim için kısa süre bekle
        }
    }

    private fun window(s: TcpSession): Int = (65535 - s.queued.get()).coerceIn(0, 65535)

    private fun sendAck(s: TcpSession) {
        writePacket(
            buildTcp(s.key.dstIp, s.key.dstPort, s.key.srcIp, s.key.srcPort, s.serverSeq, s.clientSeq, 0x10, window(s), EMPTY)
        )
    }

    private fun sendSynAck(s: TcpSession) {
        writePacket(
            buildTcp(
                s.key.dstIp, s.key.dstPort, s.key.srcIp, s.key.srcPort,
                s.serverIsn, s.clientSeq, 0x12, 65535, EMPTY, MSS
            )
        )
    }

    private fun sendRst(key: FlowKey, seq: Long, ack: Long, flags: Int) {
        writePacket(buildTcp(key.dstIp, key.dstPort, key.srcIp, key.srcPort, seq, ack, flags, 0, EMPTY))
    }

    private fun closeTcp(s: TcpSession, rst: Boolean) {
        if (s.closed) return
        s.closed = true
        tcp.remove(s.key, s)
        s.lock.withLock { s.cond.signalAll() }
        if (rst) sendRst(s.key, s.serverSeq, s.clientSeq, 0x14)
        try { s.channel.close() } catch (_: Exception) { }
    }

    // ------------------------------------------------------------------ zamanlayıcı

    private fun timerLoop() {
        var tick = 0
        while (running) {
            try { Thread.sleep(250) } catch (_: InterruptedException) { break }
            val now = System.currentTimeMillis()
            for (s in tcp.values) {
                var resend: Seg? = null
                s.lock.withLock {
                    val f = s.unacked.peekFirst()
                    if (f != null && now - f.sentAt > RTO_MS) {
                        f.sentAt = now
                        f.retries++
                        resend = f
                    }
                }
                val seg = resend
                if (seg != null) {
                    if (seg.retries > MAX_RETRIES) {
                        closeTcp(s, true)
                        continue
                    }
                    writePacket(
                        buildTcp(
                            s.key.dstIp, s.key.dstPort, s.key.srcIp, s.key.srcPort,
                            seg.seq, s.clientSeq, 0x18, window(s), seg.data
                        )
                    )
                }
                val idleLimit = if (s.serverFin || s.clientFin) 60_000L else 15 * 60_000L
                if ((s.finishAt != 0L && now > s.finishAt) || now - s.lastActive > idleLimit) {
                    closeTcp(s, s.finishAt == 0L)
                }
            }
            if (++tick % 60 == 0) { // ~15 sn: boşta kalan UDP akışlarını temizle
                for (u in udp.values) {
                    if (now - u.lastActive > 120_000L) {
                        udp.remove(u.key, u)
                        try { u.channel.close() } catch (_: Exception) { }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ paket üretimi

    private fun writePacket(pkt: ByteArray) {
        if (!running) return
        try {
            synchronized(writeLock) { tunOut.write(pkt) }
        } catch (_: Exception) {
        }
    }

    private fun ipToAddr(ip: Int): InetAddress = InetAddress.getByAddress(
        byteArrayOf((ip ushr 24).toByte(), (ip ushr 16).toByte(), (ip ushr 8).toByte(), ip.toByte())
    )

    private fun writeIpv4Header(pkt: ByteArray, total: Int, proto: Int, srcIp: Int, dstIp: Int) {
        pkt[0] = 0x45
        pkt[1] = 0
        w16(pkt, 2, total)
        w16(pkt, 4, Random.nextInt(1, 65535))
        w16(pkt, 6, 0x4000) // DF
        pkt[8] = 64
        pkt[9] = proto.toByte()
        w32(pkt, 12, srcIp.toLong() and MASK)
        w32(pkt, 16, dstIp.toLong() and MASK)
        w16(pkt, 10, 0)
        w16(pkt, 10, checksum(pkt, 0, 20, 0))
    }

    private fun buildTcp(
        srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int,
        seq: Long, ack: Long, flags: Int, window: Int, payload: ByteArray, mss: Int = 0
    ): ByteArray {
        val optLen = if (mss > 0) 4 else 0
        val hdrLen = 20 + optLen
        val tcpLen = hdrLen + payload.size
        val total = 20 + tcpLen
        val pkt = ByteArray(total)
        writeIpv4Header(pkt, total, 6, srcIp, dstIp)
        w16(pkt, 20, srcPort)
        w16(pkt, 22, dstPort)
        w32(pkt, 24, seq and MASK)
        w32(pkt, 28, ack and MASK)
        pkt[32] = ((hdrLen / 4) shl 4).toByte()
        pkt[33] = flags.toByte()
        w16(pkt, 34, window)
        if (mss > 0) {
            pkt[40] = 2; pkt[41] = 4
            w16(pkt, 42, mss)
        }
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, pkt, 20 + hdrLen, payload.size)
        w16(pkt, 36, checksum(pkt, 20, tcpLen, pseudoSum(srcIp, dstIp, 6, tcpLen)))
        return pkt
    }

    private fun buildUdp(srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val total = 20 + udpLen
        val pkt = ByteArray(total)
        writeIpv4Header(pkt, total, 17, srcIp, dstIp)
        w16(pkt, 20, srcPort)
        w16(pkt, 22, dstPort)
        w16(pkt, 24, udpLen)
        System.arraycopy(payload, 0, pkt, 28, payload.size)
        var c = checksum(pkt, 20, udpLen, pseudoSum(srcIp, dstIp, 17, udpLen))
        if (c == 0) c = 0xFFFF
        w16(pkt, 26, c)
        return pkt
    }

    private fun pseudoSum(srcIp: Int, dstIp: Int, proto: Int, len: Int): Int =
        ((srcIp ushr 16) and 0xFFFF) + (srcIp and 0xFFFF) +
            ((dstIp ushr 16) and 0xFFFF) + (dstIp and 0xFFFF) + proto + len

    private fun checksum(b: ByteArray, off: Int, len: Int, initial: Int): Int {
        var sum = initial.toLong() and 0xFFFFFFFFL
        var i = off
        val end = off + len
        while (i + 1 < end) {
            sum += (((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < end) sum += ((b[i].toInt() and 0xFF) shl 8).toLong()
        while ((sum ushr 16) != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    // ------------------------------------------------------------------ bayt yardımcıları

    private fun r16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    private fun rInt(b: ByteArray, o: Int) =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    private fun rU32(b: ByteArray, o: Int): Long = rInt(b, o).toLong() and MASK

    private fun w16(b: ByteArray, o: Int, v: Int) {
        b[o] = (v ushr 8).toByte()
        b[o + 1] = v.toByte()
    }

    private fun w32(b: ByteArray, o: Int, v: Long) {
        b[o] = (v ushr 24).toByte()
        b[o + 1] = (v ushr 16).toByte()
        b[o + 2] = (v ushr 8).toByte()
        b[o + 3] = v.toByte()
    }
}
