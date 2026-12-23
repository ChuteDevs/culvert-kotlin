// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import java.net.InetAddress
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Arguments, keys, load handling and hostile input. */
class InputTest : ClockTest() {
    private val source = address("192.0.2.1")

    private fun assertInvalid(message: String, block: () -> Unit) {
        assertEquals(message, assertFailsWith<IllegalArgumentException> { block() }.message)
    }

    private fun TestPeer.initiation() = tunnel.forceHandshake().last()

    // Arguments

    @Test
    fun argumentsThatAreNotValid() {
        val privateKey = Keys.generatePrivateKey()
        val publicKey = Keys.publicKey(Keys.generatePrivateKey())
        assertInvalid("the private key must have 32 bytes, not 31") { Tunnel(ByteArray(31), publicKey) }
        assertInvalid("the peer's public key must have 32 bytes, not 33") { Tunnel(privateKey, ByteArray(33)) }
        assertInvalid("the preshared key must have 32 bytes, not 0") { Tunnel(privateKey, publicKey, ByteArray(0)) }
        assertInvalid("the private key must have 32 bytes, not 44") { Keys.publicKey(ByteArray(44)) }
        assertInvalid("the peer's public key is not valid") { Tunnel(privateKey, ByteArray(32)) }
        assertInvalid("the index must be from 0 to 0xffffff") { Tunnel(privateKey, publicKey, index = 0x1000000) }
        assertInvalid("the index must be from 0 to 0xffffff") { Tunnel(privateKey, publicKey, index = -1) }
        assertInvalid("the keepalive interval must be from 0 to 65535 seconds") {
            Tunnel(privateKey, publicKey, persistentKeepalive = -1)
        }

        val tunnel = Tunnel(privateKey, publicKey, index = 0xffffff)
        assertInvalid("the keepalive interval must be from 0 to 65535 seconds") { tunnel.persistentKeepalive = 65536 }
        assertInvalid("a packet cannot be longer than 65535 bytes") { tunnel.write(ByteArray(65536)) }
        assertInvalid("offset 5 and length 6 do not fit into 10 bytes") { tunnel.write(ByteArray(10), 5, 6) }
        assertInvalid("offset -1 and length 1 do not fit into 10 bytes") { tunnel.write(ByteArray(10), -1, 1) }
        assertInvalid("offset 11 and length -1 do not fit into 10 bytes") { tunnel.read(null, ByteArray(10), 11) }
        val huge = Int.MAX_VALUE
        assertInvalid("offset 1 and length $huge do not fit into 10 bytes") {
            tunnel.read(null, ByteArray(10), 1, huge)
        }
    }

    @Test
    fun partsOfArrays() {
        val link = TestLink()
        link.connect()
        val packet = testPacket(1)
        val datagram = link.a.tunnel.write(ByteArray(7) + packet + ByteArray(9), 7, packet.size).single()
        assertEquals(packet.size + 32, datagram.size)
        val result = link.b.tunnel.read(null, ByteArray(3) + datagram + ByteArray(5), 3, datagram.size)
        assertContentEquals(packet, result.packet)

        val initiation = link.a.initiation()
        val response = link.b.tunnel.read(null, ByteArray(2) + initiation, 2).datagrams.single()
        assertEquals(92, response.size)
        assertTrue(link.a.tunnel.read(null, response + ByteArray(1), 0, 92).isAuthentic)
    }

    /** Callers can use the same array for every packet. */
    @Test
    fun arraysAreNeitherChangedNorKept() {
        val link = TestLink()
        val packet = testPacket(1)
        val initiation = link.a.tunnel.write(packet)
        assertContentEquals(testPacket(1), packet)
        packet.fill(0)
        link.send(link.a, initiation)
        assertContentEquals(testPacket(1), link.b.delivered.single())

        val datagram = link.a.tunnel.write(testPacket(2)).single()
        val copy = datagram.copyOf()
        val received = link.b.read(datagram).packet
        assertContentEquals(copy, datagram)
        datagram.fill(0)
        assertContentEquals(testPacket(2), received)

        val privateKey = Keys.generatePrivateKey()
        val presharedKey = ByteArray(32) { 5 }
        val peerKey = link.b.publicKey.copyOf()
        val tunnel = Tunnel(privateKey, peerKey, presharedKey)
        val peer = Tunnel(link.b.privateKey, Keys.publicKey(privateKey), presharedKey.copyOf())
        listOf(privateKey, peerKey, presharedKey).forEach { it.fill(9) }
        val response = peer.read(null, tunnel.forceHandshake().single()).datagrams.single()
        assertTrue(tunnel.read(null, response).isAuthentic)
    }

    @Test
    fun datagramsOfAnyLength() {
        val link = TestLink()
        link.connect()
        for (length in 0..200) {
            for (type in 0..5) {
                val datagram = ByteArray(length)
                if (length >= 4) datagram.writeInt(0, type)
                assertEquals(Rejection.INVALID, link.b.read(datagram).rejection)
            }
        }
        // Longer than any packet. The header is valid for the current session.
        val datagram = link.a.tunnel.write(testPacket(1)).single()
        assertEquals(Rejection.INVALID, link.b.read(datagram.copyOf(200_000)).rejection)
        assertNotNull(link.b.read(datagram).packet)
    }

    /** A counter above 2^63 is negative in Kotlin. */
    @Test
    fun hugeCounters() {
        val link = TestLink()
        link.connect()
        val datagram = link.a.tunnel.write(testPacket(1)).single()
        for (counter in listOf(-1L, -1000L, Long.MIN_VALUE, Long.MAX_VALUE, Long.MAX_VALUE - 1)) {
            val changed = datagram.copyOf().also { it.writeLong(8, counter) }
            assertEquals(Rejection.INVALID, link.b.read(changed).rejection)
        }
        assertNotNull(link.b.read(datagram).packet)
    }

    // Keys

    @Test
    fun newPrivateKey() {
        val link = TestLink()
        link.connect()
        val newKey = Keys.generatePrivateKey()
        val presharedKey = ByteArray(32) { 7 }
        val b = Tunnel(link.b.privateKey, Keys.publicKey(newKey), presharedKey)

        link.a.tunnel.setPrivateKey(newKey, presharedKey)
        val initiation = link.a.tunnel.write(testPacket(2)).single()
        assertEquals(148, initiation.size)
        // The peer still has the old public key.
        assertEquals(Rejection.HANDSHAKE, link.b.read(initiation).rejection)
        val response = b.read(null, initiation).datagrams.single()
        val datagrams = link.a.read(response).datagrams
        assertEquals(listOf(2), tags(datagrams.map { b.read(null, it).packet!! }))

        // Without a preshared key, the old one is gone.
        link.a.tunnel.setPrivateKey(newKey, null)
        val other = b.read(null, link.a.initiation()).datagrams.single()
        assertEquals(Rejection.HANDSHAKE, link.a.read(other).rejection)
    }

    @Test
    fun newPrivateKeyThatIsNotValidChangesNothing() {
        val link = TestLink()
        link.connect()
        assertFailsWith<IllegalArgumentException> { link.a.tunnel.setPrivateKey(ByteArray(31), null) }
        assertFailsWith<IllegalArgumentException> {
            link.a.tunnel.setPrivateKey(Keys.generatePrivateKey(), ByteArray(33))
        }
        link.write(link.a, testPacket(1))
        assertEquals(listOf(1), tags(link.b.delivered))
    }

    /** The peer is still the same, so what it sent before must not work again. */
    @Test
    fun newPrivateKeyKeepsReplayProtection() {
        val link = TestLink()
        val initiation = link.a.initiation()
        assertTrue(link.b.read(initiation).isAuthentic)
        link.b.tunnel.setPrivateKey(link.b.privateKey, null)
        assertEquals(Rejection.HANDSHAKE, link.b.read(initiation).rejection)
        assertTrue(link.b.read(link.a.initiation()).isAuthentic)
    }

    @Test
    fun newPrivateKeyEndsOldSessions() {
        val link = TestLink()
        link.connect()
        val late = link.a.tunnel.write(testPacket(1)).single()
        link.b.tunnel.setPrivateKey(link.b.privateKey, null)
        assertEquals(Rejection.INVALID, link.b.read(late).rejection)
    }

    @Test
    fun messagesCarryTheIndex() {
        val keyA = Keys.generatePrivateKey()
        val keyB = Keys.generatePrivateKey()
        val a = Tunnel(keyA, Keys.publicKey(keyB), index = 0xabcdef)
        val b = Tunnel(keyB, Keys.publicKey(keyA), index = 0x123456)
        fun index(datagram: ByteArray, offset: Int) = datagram.readInt(offset) ushr 8

        val response = b.read(null, a.forceHandshake().single()).datagrams.single()
        assertEquals(0xabcdef, index(response, 8))
        val keepalive = a.read(null, response).datagrams.single()
        assertEquals(0x123456, index(keepalive, 4))
        b.read(null, keepalive)
        assertEquals(0xabcdef, index(b.write(testPacket(1)).single(), 4))
        val reply = List(11) { b.read(source, a.forceHandshake().single()) }.last().cookieReply!!
        assertEquals(0xabcdef, index(reply, 4))
    }

    // Authentication

    @Test
    fun onlyMessagesFromThePeerAreAuthentic() {
        val link = TestLink()
        val initiation = link.a.initiation()
        val response = link.b.read(initiation)
        assertTrue(response.isAuthentic)
        assertFalse(link.b.read(initiation).isAuthentic)
        assertFalse(link.b.read(forgedInitiation(link.b.publicKey)).isAuthentic)

        val keepalive = link.a.read(response.datagrams.single())
        assertTrue(keepalive.isAuthentic)
        assertFalse(link.a.read(response.datagrams.single()).isAuthentic)
        assertTrue(link.b.read(keepalive.datagrams.single()).isAuthentic)
        assertFalse(link.b.read(keepalive.datagrams.single()).isAuthentic)

        val changed = link.a.tunnel.write(testPacket(1)).single().also { it[20]++ }
        assertFalse(link.b.read(changed).isAuthentic)
    }

    // Load

    @Test
    fun cookieReplyIsNotForThePeer() {
        val link = TestLink()
        repeat(10) {
            val result = link.b.tunnel.read(source, forgedInitiation(link.b.publicKey))
            assertEquals(Rejection.HANDSHAKE, result.rejection)
        }
        val result = link.b.tunnel.read(source, forgedInitiation(link.b.publicKey))
        assertEquals(64, result.cookieReply?.size)
        assertTrue(result.datagrams.isEmpty())
        assertFalse(result.isAuthentic)
        assertNull(result.rejection)
    }

    /**
     * Two peers of the same private key on one socket. The caller has to offer an
     * initiation to both tunnels, and the first one answers with the cookie.
     */
    @Test
    fun cookieWorksForAllTunnelsOnASocket() {
        val serverKey = Keys.generatePrivateKey()
        val clientKey = Keys.generatePrivateKey()
        val serverPublicKey = Keys.publicKey(serverKey)
        val other = Tunnel(serverKey, Keys.publicKey(Keys.generatePrivateKey()), index = 1)
        val right = Tunnel(serverKey, Keys.publicKey(clientKey), index = 2)
        val client = Tunnel(clientKey, serverPublicKey, index = 3)
        for (i in 0 until 100) {
            val forged = forgedInitiation(serverPublicKey)
            other.read(address("198.51.100.$i"), forged)
            right.read(address("198.51.100.$i"), forged)
        }
        val reply = other.read(source, client.forceHandshake().single()).cookieReply
        assertNull(client.read(null, assertNotNull(reply)).rejection)

        val initiation = client.forceHandshake().single()
        assertEquals(Rejection.HANDSHAKE, other.read(source, initiation).rejection)
        assertTrue(right.read(source, initiation).isAuthentic)
    }

    private fun TestLink.deliver(source: InetAddress) = b.tunnel.read(source, a.initiation())

    @Test
    fun limitWithACookie() {
        val link = TestLink()
        repeat(10) { assertTrue(link.deliver(source).isAuthentic) }
        val reply = assertNotNull(link.deliver(source).cookieReply)
        val result = link.a.read(reply)
        assertNull(result.rejection)
        assertFalse(result.isAuthentic)
        repeat(10) { assertTrue(link.deliver(source).isAuthentic) }
        assertEquals(Rejection.RATE_LIMIT, link.deliver(source).rejection)
        advance(1.0)
        assertTrue(link.deliver(source).isAuthentic)
    }

    @Test
    fun cookiesUnderLoad() {
        val link = TestLink()
        repeat(10) { assertTrue(link.deliver(source).isAuthentic) }
        val oldReply = assertNotNull(link.deliver(source).cookieReply)
        assertEquals(64, oldReply.size)
        assertEquals(3, oldReply.readInt(0))

        // Another source has its own limit.
        assertTrue(link.deliver(address("192.0.2.9")).isAuthentic)

        // That reply answers an initiation that is no longer the newest one.
        assertEquals(Rejection.INVALID, link.a.read(oldReply).rejection)
        val reply = assertNotNull(link.deliver(source).cookieReply)
        val changed = reply.copyOf().also { it[40]++ }
        assertEquals(Rejection.INVALID, link.a.read(changed).rejection)
        assertNull(link.a.read(reply).rejection)

        // With the cookie it goes through, but only from the same source.
        val elsewhere = address("192.0.2.2")
        repeat(10) { link.deliver(elsewhere) }
        val initiation = link.a.initiation()
        assertNotNull(link.b.tunnel.read(elsewhere, initiation).cookieReply)
        assertTrue(link.b.tunnel.read(source, initiation).isAuthentic)
    }

    /** B starts and is under load, so the response of A has to carry the cookie of B. */
    @Test
    fun cookieForAResponse() {
        val link = TestLink()
        repeat(10) { link.b.tunnel.read(source, forgedInitiation(link.b.publicKey)) }
        val first = link.a.read(link.b.initiation()).datagrams.single()
        val reply = assertNotNull(link.b.tunnel.read(source, first).cookieReply)
        assertNull(link.a.read(reply).rejection)
        val second = link.a.read(link.b.initiation()).datagrams.single()
        assertTrue(link.b.tunnel.read(source, second).isAuthentic)
    }

    @Test
    fun cookieExpires() {
        val link = TestLink()
        repeat(10) { link.deliver(source) }
        link.a.read(link.deliver(source).cookieReply!!)
        fun mac2() = link.a.initiation().copyOfRange(132, 148)
        assertFalse(mac2().contentEquals(ByteArray(16)))
        advance(120.0)
        assertContentEquals(ByteArray(16), mac2())
    }

    @Test
    fun cookieSecretChanges() {
        val link = TestLink()
        fun cookie(): String {
            repeat(10) { link.deliver(source) }
            val initiation = link.a.initiation()
            val reply = link.b.tunnel.read(source, initiation).cookieReply!!
            val key = Crypto.hash("cookie--".toByteArray(), link.b.publicKey)
            val mac1 = initiation.copyOfRange(116, 132)
            return Crypto.openCookie(key, reply.copyOfRange(8, 32), reply.copyOfRange(32, 64), mac1)!!.toHex()
        }
        // Another test may have made the current secret. After this it is a new one.
        cookie()
        advance(120.0)
        val first = cookie()
        advance(119.0)
        assertEquals(first, cookie())
        advance(1.0)
        assertFalse(first == cookie())
    }

    @Test
    fun limitWithoutASource() {
        val link = TestLink()
        repeat(100) { assertTrue(link.b.read(link.a.initiation()).isAuthentic) }
        assertEquals(Rejection.RATE_LIMIT, link.b.read(link.a.initiation()).rejection)
        advance(1.0)
        assertTrue(link.b.read(link.a.initiation()).isAuthentic)
    }

    @Test
    fun messagesWithoutAValidMacDoNotCount() {
        val link = TestLink()
        val forged = link.a.initiation().also { it[120]++ }
        repeat(500) { assertEquals(Rejection.INVALID, link.b.read(forged).rejection) }
        assertTrue(link.b.read(link.a.initiation()).isAuthentic)
    }

    // Hostile input

    /**
     * Nothing that was changed in transit may be delivered or throw, and the tunnel must
     * still work afterwards.
     */
    @Test
    fun randomChanges() {
        val prefix = 5
        for (obfuscation in listOf(null, obfuscation(s1 = 10, s4 = prefix, h1 = "50-60", h4 = "70"))) {
            val link = TestLink(obfuscation = obfuscation)
            link.connect()
            val samples = listOf(
                link.a.tunnel.write(testPacket(1)).single(),
                link.a.tunnel.write(testPacket(2, 4)).single(),
                link.a.initiation(),
                link.b.sent[0],
            )
            repeat(20_000) {
                val sample = samples.random()
                val datagram = when (Random.nextInt(3)) {
                    0 -> sample.copyOf(Random.nextInt(sample.size))
                    1 -> sample.copyOf(sample.size + 1 + Random.nextInt(100))
                    else -> sample.copyOf().also {
                        // The random prefix is not authenticated, so a change there has no
                        // effect.
                        val index = Random.nextInt(if (obfuscation == null) 0 else prefix, it.size)
                        it[index] = (it[index].toInt() xor Random.nextInt(1, 256)).toByte()
                    }
                }
                assertNull(link.b.read(datagram).packet)
            }
            advance(1.0)
            link.write(link.a, testPacket(3))
            assertContentEquals(testPacket(3), link.b.delivered.last())
        }
    }
}
