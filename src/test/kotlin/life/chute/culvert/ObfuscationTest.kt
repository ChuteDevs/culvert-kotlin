// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import kotlin.math.abs
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ObfuscationTest : ClockTest() {
    private val parameters = obfuscation(
        jc = 4, jmin = 50, jmax = 100,
        s1 = 15, s2 = 32, s3 = 20, s4 = 8,
        h1 = "1234567", h2 = "7654321", h3 = "3456789", h4 = "9876543-9876600",
        i1 = "<b 0xc0ff><rc 8><t>", i3 = "<r 24>",
    )

    private fun assertRejected(reason: String, make: () -> Obfuscation) {
        val message = assertFailsWith<IllegalArgumentException> { make() }.message!!
        assertTrue(reason in message, message)
    }

    // Parameters

    @Test
    fun parametersThatCannotWork() {
        assertRejected("h1 and h2 overlap") { obfuscation(h1 = "100", h2 = "100") }
        assertRejected("h1 and h4 overlap") { obfuscation(h1 = "100-300", h4 = "200-400") }
        assertRejected("h1 and h3 overlap") { obfuscation(h1 = "3") }
        assertRejected("h1 and h4 overlap") { obfuscation(h4 = "0-4294967295") }
        assertRejected("h2 ends before it starts") { obfuscation(h2 = "200-100") }
        assertRejected("h3 must be a 32-bit number") { obfuscation(h3 = "4294967296") }
        for (text in listOf("0x10", "-10", "10-", "1-2-3", "-", "\u0661", "99999999999999999999", "x")) {
            assertRejected("h4 must be a 32-bit number") { obfuscation(h4 = text) }
        }
        assertRejected("s1 + 148 must not be equal to s2 + 92") { obfuscation(s2 = 56) }
        assertRejected("s1 must not be greater than 65359") { obfuscation(s1 = 65360) }
        assertRejected("s4 must not be greater than 65475") { obfuscation(s4 = 65500) }
        assertRejected("s3 must not be negative") { obfuscation(s3 = -1) }
        assertRejected("jc must be from 0 to 65535") { obfuscation(jc = -1) }
        assertRejected("jc must be from 0 to 65535") { obfuscation(jc = 65536, jmax = 1) }
        assertRejected("jmin must not be negative") { obfuscation(jc = 1, jmin = -1, jmax = 5) }
        assertRejected("jmax must not be smaller than jmin") { obfuscation(jc = 3, jmin = 100, jmax = 50) }
        assertRejected("jmax must be set") { obfuscation(jc = 3) }
        assertRejected("jmax must not be greater than 65507") { obfuscation(jc = 3, jmax = 65508) }
        assertRejected("jc * jmax must not be greater than") { obfuscation(jc = 257, jmax = 65507) }
        assertRejected("jc * jmax must not be greater than") { obfuscation(jc = 65535, jmax = 65507) }
        assertRejected("i2: <x> is not a known tag") { obfuscation(i2 = "<x>") }
    }

    @Test
    fun defaultsArePlainWireGuard() {
        val obfuscation = obfuscation()
        assertFalse(obfuscation.isEnabled)
        assertEquals(1, obfuscation.headerFor(MessageType.INITIATION))
        assertEquals(4, null.headerFor(MessageType.TRANSPORT))
        assertFalse(obfuscation(h1 = "", h2 = " ", i1 = "").isEnabled)
        assertFalse(obfuscation(h1 = "1", h2 = "2", h3 = "3", h4 = "4").isEnabled)
        assertTrue(obfuscation(h1 = "1", h2 = "2", h3 = "3", h4 = "4-9").isEnabled)
        // Both settings keep the type that plain WireGuard has.
        val link = TestLink(obfuscation = obfuscation)
        link.write(link.a, testPacket(1))
        assertEquals(listOf(1, 4), types(link.a.sent))
    }

    @Test
    fun headerRange() {
        val obfuscation = obfuscation(h1 = "100 - 200", h2 = "4294967290-4294967295")
        val headers = List(500) { obfuscation.header(MessageType.INITIATION) }
        assertTrue(headers.all { it in 100..200 })
        assertTrue(headers.toSet().size > 1)
        val large = List(500) { obfuscation.header(MessageType.RESPONSE) }
        assertEquals((-6..-1).toSet(), large.toSet())
    }

    @Test
    fun messageTypes() {
        val datagram = ByteArray(2 + 15 + 148)
        datagram.writeInt(2 + 15, 1234567)
        fun types(length: Int) = MessageType.all.filter { parameters.matches(it, datagram, 2, length) }
        assertEquals(listOf(MessageType.INITIATION), types(15 + 148))
        assertEquals(emptyList(), types(15 + 147))
        datagram.writeInt(2 + 15, 1)
        assertEquals(emptyList(), types(15 + 148))
        for (length in 0..15) {
            assertEquals(emptyList(), types(length))
        }
    }

    // Templates

    @Test
    fun templateWithFixedAndRandomBytes() {
        val template = Template("<r 2> text between tags <b 0x85800001><B dead>")
        assertEquals(8, template.length)
        val datagrams = List(20) { template.makeDatagram().toHex() }
        assertTrue(datagrams.all { it.length == 16 && it.endsWith("85800001dead") })
        assertTrue(datagrams.toSet().size > 1)
    }

    @Test
    fun templateCharacters() {
        val digits = String(Template("<rd 200>").makeDatagram(), Charsets.ISO_8859_1)
        val letters = String(Template("<rc 200>").makeDatagram(), Charsets.ISO_8859_1)
        assertTrue(digits.all { it in '0'..'9' })
        assertTrue(letters.all { it in 'a'..'z' || it in 'A'..'Z' })
        assertTrue(letters.any { it in 'a'..'z' } && letters.any { it in 'A'..'Z' })
    }

    @Test
    fun templateTime() {
        val bytes = Template("<t>").makeDatagram()
        val seconds = bytes.readBigEndianShort(0).toLong() * 65536 + bytes.readBigEndianShort(2)
        assertTrue(abs(seconds - System.currentTimeMillis() / 1000) <= 2)
    }

    @Test
    fun templatesThatAreNotValid() {
        val specs = listOf(
            "<z 4>", "<d>", "<ds 4>", "<dz 4>", "<b 0xABC>", "<b 0xZZ>", "<b>", "<b 0x>", "<r 4", "<r>", "<r 0>",
            "<r -1>", "<r +1>", "<r 4x>", "<r \u0661>", "<r 99999999999999999999>", "<r 40000><r 40000>",
            "<>", "no tags",
        )
        for (spec in specs) {
            assertFailsWith<IllegalArgumentException>(spec) { Template(spec) }
        }
    }

    // Tunnels

    /** The ranges that the AmneziaWG documentation gives. */
    @Test
    fun longPrefixes() {
        val sets = listOf(
            obfuscation(s1 = 116, s2 = 61),
            obfuscation(s1 = 150, s2 = 149, s3 = 150, s4 = 150),
            obfuscation(s1 = 1132, s2 = 1187, s3 = 1216, s4 = 40),
            obfuscation(jc = 2, jmin = 0, jmax = 1),
        )
        for (obfuscation in sets) {
            val link = TestLink(obfuscation = obfuscation)
            link.write(link.a, testPacket(1, 1300))
            link.write(link.b, testPacket(2, 65507))
            assertContentEquals(testPacket(1, 1300), link.b.delivered.single())
            assertContentEquals(testPacket(2, 65507), link.a.delivered.single())
            assertTrue(link.a.sent.all { it.isNotEmpty() })
        }
    }

    @Test
    fun obfuscatedTunnel() {
        val link = TestLink(obfuscation = parameters)
        link.write(link.a, testPacket(1))
        link.write(link.b, testPacket(2))
        assertContentEquals(testPacket(1), link.b.delivered.single())
        assertContentEquals(testPacket(2), link.a.delivered.single())

        // i1, i3, four junk datagrams, the initiation, then the packet.
        val sent = link.a.sent
        assertEquals(8, sent.size)
        assertEquals(14, sent[0].size)
        assertEquals("c0ff", sent[0].copyOf(2).toHex())
        assertEquals(24, sent[1].size)
        assertTrue(sent.subList(2, 6).all { it.size in 50..100 })
        assertEquals(15 + 148, sent[6].size)
        assertEquals(8 + 32 + testPacket(1).size, sent[7].size)
        assertEquals(32 + 92, link.b.sent[0].size)
        assertEquals(1234567, sent[6].readInt(15))
        assertTrue(sent[7].readInt(8) in 9876543..9876600)
    }

    /**
     * With these header ranges, almost any data looks like a handshake message if it has
     * the right length. It must arrive all the same.
     */
    @Test
    fun dataThatLooksLikeAHandshakeMessage() {
        val obfuscation = obfuscation(
            s1 = 15, s2 = 32, s3 = 20, s4 = 8,
            h1 = "10-2000000000", h2 = "2000000001-3000000000", h3 = "3000000001-4294967295",
        )
        val link = TestLink(obfuscation = obfuscation)
        link.connect()
        // These are as long as an initiation, a response and a cookie reply.
        for (length in listOf(15 + 148, 32 + 92, 20 + 64)) {
            for (i in 0 until 300) {
                link.write(link.a, testPacket(i, length - 8 - 32 - 28))
            }
            assertEquals((0 until 300).toList(), tags(link.b.delivered))
            link.b.delivered.clear()
        }
        assertEquals(1, link.b.tunnel.stats.let { it.handshakeAttempts + link.a.tunnel.stats.handshakeAttempts })
    }

    @Test
    fun everyInitiationHasPreludes() {
        val tunnel = TestLink(obfuscation = obfuscation(jc = 3, jmin = 10, jmax = 20, i1 = "<r 5>")).a.tunnel
        assertEquals(5, tunnel.write(testPacket(1)).size)
        advance(6.0)
        assertEquals(5, tunnel.tick().datagrams.size)
        assertEquals(5, tunnel.forceHandshake().size)
    }

    @Test
    fun junkOrTemplatesAloneAreEnough() {
        val junk = TestLink(obfuscation = obfuscation(jc = 50, jmin = 10, jmax = 20)).a.tunnel.forceHandshake()
        assertEquals(51, junk.size)
        assertTrue(junk.dropLast(1).map { it.size }.toSet().size > 1)
        assertEquals(2, TestLink(obfuscation = obfuscation(i5 = "<r 5>")).a.tunnel.forceHandshake().size)
    }

    /** A constant prefix would make the datagrams easy to recognize. */
    @Test
    fun prefixesAndJunkAreRandom() {
        val link = TestLink(obfuscation = parameters)
        link.connect()
        link.write(link.a, testPacket(1))
        link.connect()
        val initiations = link.a.sent.filter { it.size == 15 + 148 }.map { it.copyOf(15).toHex() }
        val responses = link.b.sent.filter { it.size == 32 + 92 }.map { it.copyOf(32).toHex() }
        val transportSizes = setOf(8 + 32, 8 + 32 + testPacket(1).size)
        val data = link.a.sent.filter { it.size in transportSizes }.map { it.copyOf(8).toHex() }
        val junk = link.a.sent.subList(1, 6).map { it.copyOf(16).toHex() }
        assertEquals(listOf(2, 2, 3, 5), listOf(initiations, responses, data, junk).map { it.toSet().size })

        val source = address("192.0.2.1")
        val replies = List(13) { link.b.tunnel.read(source, link.a.tunnel.forceHandshake().last()).cookieReply }
            .filterNotNull()
        assertTrue(replies.size > 1)
        assertEquals(replies.size, replies.map { it.copyOf(20).toHex() }.toSet().size)
    }

    @Test
    fun obfuscatedTrafficSurvivesRekeying() {
        val link = TestLink(obfuscation = parameters)
        link.run(400) { link.write(link.a, testPacket(it)) }
        assertEquals((0 until 400).toList(), tags(link.b.delivered))
    }

    @Test
    fun plainAndObfuscatedPeersDoNotConnect() {
        val plain = TestLink().a
        val obfuscated = TestLink(obfuscation = parameters).a
        assertEquals(Rejection.INVALID, obfuscated.read(plain.tunnel.forceHandshake().last()).rejection)
        assertEquals(Rejection.INVALID, plain.read(obfuscated.tunnel.forceHandshake().last()).rejection)
    }

    @Test
    fun obfuscatedCookieReply() {
        val link = TestLink(obfuscation = parameters)
        val source = address("192.0.2.1")
        repeat(10) { assertTrue(link.b.tunnel.read(source, link.a.tunnel.forceHandshake().last()).isAuthentic) }
        val reply = assertNotNull(link.b.tunnel.read(source, link.a.tunnel.forceHandshake().last()).cookieReply)
        assertEquals(20 + 64, reply.size)
        assertEquals(3456789, reply.readInt(20))
        assertNull(link.a.read(reply).rejection)
    }
}
