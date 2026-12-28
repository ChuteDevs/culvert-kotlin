// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import java.net.InetAddress
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.BeforeTest

/** Tests in which time passes only when they say so. */
abstract class ClockTest {
    private var now = 0.0

    @BeforeTest
    fun setClock() {
        now = 1000.0
        Clock.testClock = { now }
    }

    @AfterTest
    fun resetClock() {
        Clock.testClock = null
    }

    protected fun advance(seconds: Double) {
        now += seconds
    }

    /** Tick both peers once per second. */
    protected fun TestLink.run(seconds: Int, each: (second: Int) -> Unit = {}) {
        for (second in 0 until seconds) {
            advance(1.0)
            send(a, a.tunnel.tick().datagrams)
            send(b, b.tunnel.tick().datagrams)
            each(second)
        }
    }

    /**
     * Tick both peers every 250 ms and send a packet both ways once per second, on a
     * network that takes [delay] seconds in each direction.
     *
     * [bIsLinuxServer] makes B behave like a server that runs WireGuard for Linux. It
     * sends no packet before it has received one. When it answers an initiation, it
     * forgets the session it had made for the one before, unless A has used it by then.
     */
    protected fun TestLink.runWithDelay(seconds: Int, delay: Double, bIsLinuxServer: Boolean = false) {
        class Transit(val arrivesAt: Double, val receiver: TestPeer, val datagram: ByteArray)

        val network = ArrayDeque<Transit>()
        // Indexes of sessions, for bIsLinuxServer.
        var unused: Int? = null
        val forgotten = HashSet<Int>()
        fun transmit(sender: TestPeer, datagrams: List<ByteArray>) {
            sender.sent += datagrams
            if (bIsLinuxServer && sender === b) {
                for (response in datagrams.filter { it.readInt(0) == 2 }) {
                    unused?.let { forgotten += it }
                    unused = response.readInt(4)
                }
            }
            datagrams.mapTo(network) { Transit(now + delay, other(sender), it) }
        }
        // Steps of 10 ms. The peers do not tick at the same moment.
        for (step in 0 until seconds * 100) {
            advance(0.01)
            while (network.isNotEmpty() && network.first().arrivesAt <= now) {
                val transit = network.removeFirst()
                if (transit.receiver === b && transit.datagram.readInt(0) == 4) {
                    val index = transit.datagram.readInt(4)
                    if (index in forgotten) continue
                    if (index == unused) unused = null
                }
                val result = transit.receiver.read(transit.datagram)
                result.packet?.let { transit.receiver.delivered += it }
                transmit(transit.receiver, result.datagrams)
            }
            if (step % 100 == 50) {
                transmit(a, a.tunnel.write(testPacket(step)))
                if (!bIsLinuxServer || b.delivered.isNotEmpty()) {
                    transmit(b, b.tunnel.write(testPacket(step)))
                }
            }
            if (step % 25 == 0) transmit(a, a.tunnel.tick().datagrams)
            if (step % 25 == 10) transmit(b, b.tunnel.tick().datagrams)
        }
    }
}

/** An IPv4 UDP packet. The [tag] is in the first four bytes of the payload. */
internal fun testPacket(tag: Int, payloadLength: Int = 64): ByteArray {
    val packet = ByteArray(28 + payloadLength)
    packet[0] = 0x45
    packet[2] = (packet.size shr 8).toByte()
    packet[3] = packet.size.toByte()
    packet[8] = 64
    packet[9] = 17
    byteArrayOf(192.toByte(), 0, 2, 1, 192.toByte(), 0, 2, 2).copyInto(packet, 12)
    packet.writeInt(28, tag)
    return packet
}

internal fun tags(packets: List<ByteArray>): List<Int> = packets.map { it.readInt(28) }

/** Message types of plain WireGuard datagrams. */
internal fun types(datagrams: List<ByteArray>): List<Int> = datagrams.map { it.readInt(0) }

internal fun hex(text: String): ByteArray = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

internal fun address(text: String): InetAddress = InetAddress.getByName(text)

/**
 * An initiation that anyone could make who knows this public key. The mac is valid, and
 * the rest is random unless there is an [ephemeral] key.
 */
internal fun forgedInitiation(publicKey: ByteArray, ephemeral: ByteArray = Random.nextBytes(32)): ByteArray {
    val message = Random.nextBytes(116) + ByteArray(32)
    message.writeInt(0, 1)
    ephemeral.copyInto(message, 8)
    Crypto.mac(Crypto.hash("mac1----".toByteArray(), publicKey), message, 116).copyInto(message, 116)
    return message
}

internal fun obfuscation(
    jc: Int = 0, jmin: Int = 0, jmax: Int = 0,
    s1: Int = 0, s2: Int = 0, s3: Int = 0, s4: Int = 0,
    h1: String? = null, h2: String? = null, h3: String? = null, h4: String? = null,
    i1: String? = null, i2: String? = null, i3: String? = null, i4: String? = null, i5: String? = null,
): Obfuscation = Obfuscation.Builder().also {
    it.jc = jc; it.jmin = jmin; it.jmax = jmax
    it.s1 = s1; it.s2 = s2; it.s3 = s3; it.s4 = s4
    it.h1 = h1; it.h2 = h2; it.h3 = h3; it.h4 = h4
    it.i1 = i1; it.i2 = i2; it.i3 = i3; it.i4 = i4; it.i5 = i5
}.build()

class TestPeer internal constructor(internal val privateKey: ByteArray, internal val tunnel: Tunnel) {
    internal val publicKey = Keys.publicKey(privateKey)

    /** IP packets that came out of the tunnel. */
    internal val delivered = ArrayList<ByteArray>()

    /** Everything this peer has sent through a [TestLink], in order. */
    internal val sent = ArrayList<ByteArray>()

    internal fun read(datagram: ByteArray): ReadResult = tunnel.read(null, datagram)
}

/** Carries datagrams between two peers that know each other's keys. */
class TestLink internal constructor(
    keepalive: Int = 0, presharedKey: ByteArray? = null, obfuscation: Obfuscation? = null,
) {
    internal val a: TestPeer
    internal val b: TestPeer
    internal var dropFromA = false
    internal var dropFromB = false

    init {
        val keyA = Keys.generatePrivateKey()
        val keyB = Keys.generatePrivateKey()
        a = TestPeer(keyA, Tunnel(keyA, Keys.publicKey(keyB), presharedKey, keepalive, 1, obfuscation))
        b = TestPeer(keyB, Tunnel(keyB, Keys.publicKey(keyA), presharedKey, 0, 2, obfuscation))
    }

    internal fun other(peer: TestPeer) = if (peer === a) b else a

    /** Send these and carry everything that follows from them. */
    internal fun send(sender: TestPeer, datagrams: List<ByteArray>) {
        for (datagram in datagrams) {
            sender.sent += datagram
            if (if (sender === a) dropFromA else dropFromB) {
                continue
            }
            val receiver = other(sender)
            val result = receiver.read(datagram)
            result.packet?.let { receiver.delivered += it }
            send(receiver, result.datagrams)
        }
    }

    /** Write a packet and carry everything that follows from it. */
    internal fun write(sender: TestPeer, packet: ByteArray) = send(sender, sender.tunnel.write(packet))

    /** Complete a handshake that A starts. */
    internal fun connect() = send(a, a.tunnel.forceHandshake())
}
