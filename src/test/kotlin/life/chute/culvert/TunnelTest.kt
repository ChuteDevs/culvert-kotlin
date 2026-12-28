// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import java.util.concurrent.Callable
import java.util.concurrent.Executors
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Two tunnels talking to each other through the public API. */
class TunnelTest : ClockTest() {
    private fun countOfType(datagrams: List<ByteArray>, type: Int) = types(datagrams).count { it == type }

    /** Nothing to deliver and exactly one datagram of this type to send. */
    private fun assertAnswer(type: Int, result: ReadResult): ByteArray {
        assertEquals(listOf(type), types(result.datagrams))
        assertNull(result.packet)
        assertNull(result.cookieReply)
        assertNull(result.rejection)
        return result.datagrams.single()
    }

    private fun field(owner: Any, name: String) =
        owner.javaClass.getDeclaredField(name).apply { isAccessible = true }

    private fun assertRejected(reason: Rejection, result: ReadResult) {
        assertEquals(reason, result.rejection)
        assertNull(result.packet)
        assertTrue(result.datagrams.isEmpty())
    }

    // Handshake

    @Test
    fun handshakeMessages() {
        val link = TestLink()
        val initiation = link.a.tunnel.forceHandshake().single()
        assertEquals(148, initiation.size)
        assertEquals(1, initiation.readInt(0))
        val response = assertAnswer(2, link.b.read(initiation))
        assertEquals(92, response.size)
        val keepalive = assertAnswer(4, link.a.read(response))
        assertEquals(32, keepalive.size)
        val nothing = link.b.read(keepalive)
        assertTrue(nothing.isAuthentic)
        assertTrue(nothing.datagrams.isEmpty())
        assertNull(nothing.packet)
        assertNull(nothing.rejection)
    }

    @Test
    fun packetsPassBothWays() {
        val link = TestLink()
        link.connect()
        for (i in 0 until 100) {
            link.write(link.a, testPacket(i, 4 + i * 13))
            link.write(link.b, testPacket(1000 + i, 4 + i * 7))
        }
        assertEquals(100, link.a.delivered.size)
        assertEquals(100, link.b.delivered.size)
        assertContentEquals(testPacket(99, 4 + 99 * 13), link.b.delivered[99])
        assertContentEquals(testPacket(1099, 4 + 99 * 7), link.a.delivered[99])
    }

    @Test
    fun presharedKey() {
        val link = TestLink(presharedKey = Random.nextBytes(32))
        link.write(link.a, testPacket(7))
        assertEquals(listOf(7), tags(link.b.delivered))
    }

    @Test
    fun differentPresharedKeysDoNotConnect() {
        val link = TestLink()
        val other = Tunnel(link.a.privateKey, link.b.publicKey, presharedKey = ByteArray(32) { 1 })
        val response = assertAnswer(2, link.b.read(other.forceHandshake().single()))
        assertRejected(Rejection.HANDSHAKE, other.read(null, response))
    }

    @Test
    fun queuedPacketsArriveInOrder() {
        val link = TestLink()
        val initiation = link.a.tunnel.write(testPacket(0))
        assertEquals(listOf(1), types(initiation))
        for (i in 1 until 20) {
            assertTrue(link.a.tunnel.write(testPacket(i)).isEmpty())
        }
        link.send(link.a, initiation)
        assertEquals((0 until 20).toList(), tags(link.b.delivered))
    }

    @Test
    fun queueHoldsAtMost256Packets() {
        val link = TestLink()
        val initiation = link.a.tunnel.write(testPacket(0))
        for (i in 1 until 300) {
            link.a.tunnel.write(testPacket(i))
        }
        link.send(link.a, initiation)
        assertEquals((0 until 256).toList(), tags(link.b.delivered))
    }

    @Test
    fun initiationsThatCrossBothConnect() {
        val link = TestLink()
        val initiationA = link.a.tunnel.forceHandshake().single()
        val initiationB = link.b.tunnel.forceHandshake().single()
        val responseA = assertAnswer(2, link.a.read(initiationB))
        val responseB = assertAnswer(2, link.b.read(initiationA))
        val keepaliveA = assertAnswer(4, link.a.read(responseB))
        val keepaliveB = assertAnswer(4, link.b.read(responseA))
        link.send(link.a, listOf(keepaliveA))
        link.send(link.b, listOf(keepaliveB))

        link.write(link.a, testPacket(1))
        link.write(link.b, testPacket(2))
        assertEquals(listOf(1), tags(link.b.delivered))
        assertEquals(listOf(2), tags(link.a.delivered))
    }

    /**
     * Both sessions get old at the same moment, so both peers rekey at once, again and
     * again. That must not make them replace each other's handshake forever.
     */
    @Test
    fun peersThatRekeyAtTheSameTime() {
        for (delay in listOf(0.02, 0.13, 0.3, 0.5, 1.0)) {
            val link = TestLink()
            val initiationA = link.a.tunnel.forceHandshake().single()
            val initiationB = link.b.tunnel.forceHandshake().single()
            val responseA = link.a.read(initiationB).datagrams
            link.send(link.b, link.b.read(initiationA).datagrams)
            link.send(link.a, responseA)

            link.runWithDelay(500, delay)
            val initiations = countOfType(link.a.sent, 1) + countOfType(link.b.sent, 1)
            assertTrue(initiations <= 10, "delay $delay: $initiations initiations")
            assertTrue(link.a.delivered.size >= 498, "delay $delay: ${link.a.delivered.size} packets")
            assertTrue(link.b.delivered.size >= 498, "delay $delay: ${link.b.delivered.size} packets")
        }
    }

    @Test
    fun forcedHandshakeDoesNotSpoilTheOneBefore() {
        val link = TestLink()
        val initiationA = link.a.tunnel.forceHandshake().single()
        assertAnswer(2, link.a.read(link.b.tunnel.forceHandshake().single()))
        val response = assertAnswer(2, link.b.read(initiationA))
        link.a.tunnel.forceHandshake()
        assertAnswer(4, link.a.read(response))
    }

    /**
     * The peer keeps only its newest session, so a response to the older initiation must
     * not end the handshake that is still going on.
     */
    @Test
    fun bothOfTwoInitiationsAreAnswered() {
        val link = TestLink()
        val first = assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
        val second = assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
        assertAnswer(4, link.a.read(first))
        assertAnswer(4, link.a.read(second))
    }

    /** Forged messages must not use up the indexes that tell sessions apart. */
    @Test
    fun forgedInitiationsDoNotDisturbSessions() {
        val link = TestLink()
        link.connect()
        repeat(255) {
            advance(0.02)
            assertRejected(Rejection.HANDSHAKE, link.b.read(forgedInitiation(link.b.publicKey)))
        }
        link.connect()
        for (i in 0 until 20) {
            link.write(link.a, testPacket(i))
        }
        assertEquals(20, link.b.delivered.size)
    }

    @Test
    fun sessionsKeepTheirIndexWhenTheCounterWraps() {
        val link = TestLink()
        link.connect()
        // Every one of these takes an index and is never answered.
        repeat(255) { link.a.tunnel.forceHandshake() }
        advance(1.0)
        link.connect()
        link.write(link.b, testPacket(1))
        assertEquals(listOf(1), tags(link.a.delivered))
    }

    @Test
    fun responderKeepsOldSessionUntilNewOneIsConfirmed() {
        val link = TestLink()
        link.connect()
        advance(1.0)
        // A starts a new handshake and the response is lost, so only B has the new session.
        assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
        link.write(link.b, testPacket(3))
        assertEquals(listOf(3), tags(link.a.delivered))
    }

    /** New sessions that nobody has used must not push out the one that is in use. */
    @Test
    fun unconfirmedSessionsDoNotReplaceTheCurrentOne() {
        val link = TestLink()
        link.connect()
        repeat(20) { assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single())) }
        link.write(link.a, testPacket(1))
        link.write(link.b, testPacket(2))
        assertEquals(listOf(1), tags(link.b.delivered))
        assertEquals(listOf(2), tags(link.a.delivered))
    }

    @Test
    fun responseToThePreviousInitiationIsAccepted() {
        val link = TestLink()
        val response = assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
        link.a.tunnel.forceHandshake()
        assertAnswer(4, link.a.read(response))
    }

    /**
     * The initiation of the peer ends ours. The response to ours may still be on its way,
     * but one that was held back must not start a session much later.
     */
    @Test
    fun responseToAnInitiationThatIsNoLongerRepeated() {
        for (delay in listOf(9.0, 10.0)) {
            val link = TestLink()
            val response = link.b.read(link.a.tunnel.forceHandshake().single()).datagrams.single()
            advance(1.0)
            link.send(link.b, link.b.tunnel.forceHandshake())
            advance(delay - 1.0)
            val result = link.a.read(response)
            if (delay < 10) assertAnswer(4, result) else assertRejected(Rejection.HANDSHAKE, result)
        }
    }

    /** No tick has removed the initiation by then. */
    @Test
    fun responseThatComesTooLateIsRejected() {
        for (delay in listOf(89.0, 90.0)) {
            val link = TestLink()
            val response = link.b.read(link.a.tunnel.forceHandshake().single()).datagrams.single()
            advance(delay)
            val result = link.a.read(response)
            if (delay < 90) assertAnswer(4, result) else assertRejected(Rejection.HANDSHAKE, result)
        }
    }

    /**
     * Both peers start at the same moment, and a response takes longer than the five
     * seconds after which an initiation is repeated.
     */
    @Test
    fun initiationsThatCrossOnASlowLink() {
        val link = TestLink()
        link.runWithDelay(60, 3.0)
        assertTrue(link.a.delivered.size >= 50, "${link.a.delivered.size}")
        assertTrue(link.b.delivered.size >= 50, "${link.b.delivered.size}")
    }

    /**
     * A repeated initiation makes the peer replace the session that it has just made. If
     * that went on after a response, no session would last long enough to be used.
     */
    @Test
    fun responseToThePreviousInitiationEndsTheRetries() {
        val link = TestLink()
        val first = assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
        advance(6.0)
        val second = assertAnswer(2, link.b.read(link.a.tunnel.tick().datagrams.single()))
        assertAnswer(4, link.a.read(first))
        repeat(9) {
            advance(1.0)
            assertEquals(emptyList(), types(link.a.tunnel.tick().datagrams))
        }
        // The peer uses only the session of the second one.
        assertAnswer(4, link.a.read(second))
    }

    /** What is sent before the server uses the same session as we do is lost. */
    @Test
    fun slowLinkToALinuxServer() {
        // Packets are sent at 0.5 s, 1.5 s and so on, and have the time as the tag.
        val expected = (2050..5450 step 100).toList()
        for (delay in listOf(1.0, 2.7, 3.5, 4.5)) {
            val link = TestLink()
            link.runWithDelay(60, delay, bIsLinuxServer = true)
            assertTrue(types(link.a.sent).count { it == 1 } <= 2, "delay $delay")
            assertTrue(tags(link.b.delivered).containsAll(expected), "delay $delay")
            assertTrue(tags(link.a.delivered).containsAll(expected), "delay $delay")
        }
    }

    @Test
    fun replayedInitiationIsRejected() {
        val link = TestLink()
        val initiation = link.a.tunnel.forceHandshake().single()
        assertAnswer(2, link.b.read(initiation))
        assertRejected(Rejection.HANDSHAKE, link.b.read(initiation))
        assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
    }

    @Test
    fun olderInitiationIsRejected() {
        val link = TestLink()
        val old = link.a.tunnel.forceHandshake().single()
        assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
        assertRejected(Rejection.HANDSHAKE, link.b.read(old))
    }

    /** An app may replace a tunnel at any time. The peer remembers the last timestamp. */
    @Test
    fun newTunnelsWithTheSameKeysConnectAtOnce() {
        val link = TestLink()
        repeat(200) {
            advance(0.1)
            val tunnel = Tunnel(link.a.privateKey, link.b.publicKey)
            assertAnswer(2, link.b.read(tunnel.forceHandshake().single()))
        }
    }

    /** The peer ignores everything that is not newer, even if our clock was wrong before. */
    @Test
    fun systemClockThatIsSetBack() {
        val link = TestLink()
        fun setTimestamp(tunnel: Tunnel, name: String) {
            val handshake = field(tunnel, "handshake").get(tunnel)
            field(handshake, name).set(handshake, hex("500000000000000000000000"))
        }
        setTimestamp(link.a.tunnel, "lastSentTimestamp")
        setTimestamp(link.b.tunnel, "lastReceivedTimestamp")
        repeat(2) { assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single())) }
    }

    @Test
    fun responderMovesToTheNewSession() {
        val link = TestLink()
        link.connect()
        val before = link.b.tunnel.write(testPacket(1)).single().readInt(4)
        advance(1.0)
        link.connect()
        assertTrue(before != link.b.tunnel.write(testPacket(2)).single().readInt(4))
    }

    @Test
    fun initiationFromAnotherKeyIsRejected() {
        val link = TestLink()
        val stranger = Tunnel(Keys.generatePrivateKey(), link.b.publicKey)
        assertRejected(Rejection.HANDSHAKE, link.b.read(stranger.forceHandshake().single()))
        assertRejected(Rejection.INVALID, link.b.read(TestLink().a.tunnel.forceHandshake().single()))
    }

    /**
     * With these keys the shared secret is always zero. Anyone can send one, so it must
     * not throw.
     */
    @Test
    fun ephemeralKeysOfLowOrderAreRejected() {
        val link = TestLink()
        val lowOrder = listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ).map(::hex)
        for (key in lowOrder) {
            assertRejected(Rejection.HANDSHAKE, link.b.read(forgedInitiation(link.b.publicKey, key)))
        }

        val response = assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
        for (key in lowOrder) {
            val changed = response.copyOf()
            key.copyInto(changed, 12)
            val macKey = Crypto.hash("mac1----".toByteArray(), link.a.publicKey)
            Crypto.mac(macKey, changed, 60).copyInto(changed, 60)
            assertRejected(Rejection.HANDSHAKE, link.a.read(changed))
        }
        assertAnswer(4, link.a.read(response))
    }

    // Transport data

    @Test
    fun replayedAndReorderedData() {
        val link = TestLink()
        link.connect()
        val datagrams = List(1100) { link.a.tunnel.write(testPacket(it, 32)).single() }
        fun arrives(index: Int) = link.b.read(datagrams[index]).packet != null

        // Out of order, across the edges of the 64-bit words of the window.
        for (index in listOf(70, 3, 64, 63, 0, 65, 1)) {
            assertTrue(arrives(index), "$index")
            assertFalse(arrives(index), "$index")
        }
        assertTrue(arrives(1099))
        assertTrue(arrives(100))
        assertFalse(arrives(70))
        // More than 1024 packets behind the newest one.
        assertFalse(arrives(10))
    }

    @Test
    fun changedDataIsRejectedAndDoesNotUseUpTheCounter() {
        val link = TestLink()
        link.connect()
        val datagram = link.a.tunnel.write(testPacket(1, 32)).single()
        for (i in datagram.indices) {
            val changed = datagram.copyOf()
            changed[i] = (changed[i].toInt() xor 0x10).toByte()
            assertRejected(Rejection.INVALID, link.b.read(changed))
        }
        assertNotNull(link.b.read(datagram).packet)
    }

    @Test
    fun paddingAfterTheInnerPacketIsRemoved() {
        val link = TestLink()
        link.connect()
        val packet = testPacket(1, 33)
        link.write(link.a, packet.copyOf(80))
        assertContentEquals(packet, link.b.delivered.single())
        assertEquals(packet.size.toLong(), link.b.tunnel.stats.receivedBytes)
    }

    @Test
    fun malformedInnerPacketsAreDropped() {
        val link = TestLink()
        link.connect()
        val tooLong = testPacket(1, 32).also { it[3]++ }
        val version = testPacket(1, 32).also { it[0] = 0x55 }
        val noHeader = testPacket(1, 32).also { it[3] = 19 }
        val short = testPacket(1, 32).copyOf(19)
        val shortIPv6 = ByteArray(39).also { it[0] = 0x60 }
        val longIPv6 = ByteArray(60).also { it[0] = 0x60; it[5] = 21 }
        for (packet in listOf(tooLong, version, noHeader, short, shortIPv6, longIPv6)) {
            val result = link.b.read(link.a.tunnel.write(packet).single())
            assertRejected(Rejection.INVALID, result)
            assertTrue(result.isAuthentic)
        }
    }

    @Test
    fun ipv6() {
        val link = TestLink()
        link.connect()
        val packet = ByteArray(60) { it.toByte() }.also { it[0] = 0x60; it[4] = 0; it[5] = 20 }
        link.write(link.a, packet)
        link.write(link.a, packet.copyOf(70))
        assertEquals(2, link.b.delivered.size)
        assertContentEquals(packet, link.b.delivered[0])
        assertContentEquals(packet, link.b.delivered[1])
    }

    @Test
    fun largestPacket() {
        val link = TestLink()
        link.connect()
        val packet = testPacket(1, 65535 - 28)
        link.write(link.a, packet)
        assertContentEquals(packet, link.b.delivered.single())
    }

    @Test
    fun stats() {
        val link = TestLink()
        assertNull(link.a.tunnel.stats.secondsSinceLastHandshake)
        assertNull(link.a.tunnel.stats.lastRoundTripTime)

        val response = link.b.read(link.a.tunnel.forceHandshake().single()).datagrams.single()
        advance(0.25)
        link.send(link.a, link.a.read(response).datagrams)
        link.write(link.a, testPacket(1, 72))
        advance(3.0)

        val stats = link.a.tunnel.stats
        assertEquals(1, stats.handshakeAttempts)
        assertEquals(0.25, stats.lastRoundTripTime!!, 0.001)
        assertEquals(3.0, stats.secondsSinceLastHandshake!!, 0.001)
        assertEquals(100, stats.sentBytes)
        assertEquals(0, stats.receivedBytes)
        assertEquals(100, link.b.tunnel.stats.receivedBytes)
        assertNull(link.b.tunnel.stats.lastRoundTripTime)
    }

    @Test
    fun estimatedLoss() {
        val link = TestLink()
        assertEquals(0.0, link.b.tunnel.stats.estimatedLoss)
        link.connect()
        // The keepalive that confirmed the session has arrived, and 25 of the next 99.
        for (i in 1..99) {
            link.dropFromA = i % 4 != 0
            link.write(link.a, testPacket(i))
        }
        link.dropFromA = false
        link.write(link.a, testPacket(100))
        assertEquals(1 - 26.0 / 101, link.b.tunnel.stats.estimatedLoss, 0.001)
        // A newer session without loss has three times the weight.
        link.connect()
        link.write(link.a, testPacket(1))
        assertEquals((1 - 26.0 / 101) / 4, link.b.tunnel.stats.estimatedLoss, 0.001)
        // Sessions do not stay around after they have ended.
        advance(180.0)
        link.b.tunnel.tick()
        assertEquals(0.0, link.b.tunnel.stats.estimatedLoss)
    }

    // Timers

    @Test
    fun retriesEveryFiveSecondsAndGivesUpAfterNinety() {
        val tunnel = TestLink().a.tunnel
        assertEquals(listOf(1), types(tunnel.write(testPacket(1))))
        var retries = 0
        var gaveUpAt = 0
        for (second in 1..120) {
            advance(1.0)
            val result = tunnel.tick()
            retries += countOfType(result.datagrams, 1)
            if (result.hasGivenUp) {
                gaveUpAt = second
                break
            }
        }
        assertEquals(90, gaveUpAt)
        // A retry is due after 5 to 5.333 seconds, so on the 5th or 6th tick.
        assertTrue(retries in 14..17, "$retries")

        // The packet was dropped, and nothing happens until the next one.
        advance(60.0)
        val result = tunnel.tick()
        assertTrue(result.datagrams.isEmpty())
        assertFalse(result.hasGivenUp)
        assertEquals(listOf(1), types(tunnel.write(testPacket(2))))
    }

    @Test
    fun packetsQueuedBeforeGivingUpAreDropped() {
        val link = TestLink()
        link.a.tunnel.write(testPacket(1))
        link.a.tunnel.write(testPacket(2))
        link.dropFromA = true
        link.run(95)
        link.dropFromA = false
        link.write(link.a, testPacket(3))
        assertEquals(listOf(3), tags(link.b.delivered))
    }

    /**
     * The peer may not have been able to reach us either. Then it still has the session,
     * and what it sends must not be lost until it notices.
     */
    @Test
    fun givingUpKeepsSessionsThatCanStillReceive() {
        val link = TestLink()
        link.connect()
        val first = link.a.tunnel.write(testPacket(1)).single()
        val second = link.a.tunnel.write(testPacket(2)).single()
        link.b.tunnel.forceHandshake()
        advance(90.0)
        assertTrue(link.b.tunnel.tick().hasGivenUp)

        // B starts over as soon as it has something to send.
        assertEquals(listOf(1), types(link.b.tunnel.write(testPacket(3))))
        val result = link.b.read(first)
        assertEquals(listOf(1), tags(listOfNotNull(result.packet)))
        assertTrue(result.isAuthentic)
        // A has used the session, so B sends with it again.
        link.send(link.b, result.datagrams)
        assertEquals(listOf(3), tags(link.a.delivered))

        advance(90.0)
        assertRejected(Rejection.INVALID, link.b.read(second))
    }

    /** The end of the session has to be avoided, but only the initiator does that. */
    @Test
    fun initiatorThatOnlyReceivesRekeysAfter165Seconds() {
        val link = TestLink()
        link.connect()
        link.write(link.b, testPacket(1))
        link.run(20)
        advance(144.0)
        assertTrue(link.a.tunnel.tick().datagrams.isEmpty())
        advance(2.0)
        assertEquals(listOf(1), types(link.a.tunnel.tick().datagrams))
    }

    @Test
    fun responderDoesNotRekey() {
        val link = TestLink()
        link.connect()
        advance(119.0)
        link.b.tunnel.write(testPacket(1))
        advance(3.0)
        assertTrue(link.b.tunnel.tick().datagrams.isEmpty())
    }

    @Test
    fun trafficSurvivesRekeying() {
        val link = TestLink()
        link.connect()
        link.run(600) {
            link.write(link.a, testPacket(it))
            link.write(link.b, testPacket(it))
        }
        assertEquals((0 until 600).toList(), tags(link.a.delivered))
        assertEquals((0 until 600).toList(), tags(link.b.delivered))
        // One handshake at the start and one every 120 seconds, all from A.
        assertTrue(countOfType(link.a.sent, 1) in 5..6)
        assertEquals(0, countOfType(link.b.sent, 1))
    }

    @Test
    fun sessionEndsAfter180Seconds() {
        val link = TestLink()
        link.connect()
        val late = link.a.tunnel.write(testPacket(1)).single()
        advance(180.0)
        assertRejected(Rejection.INVALID, link.b.read(late))
        assertEquals(listOf(1), types(link.a.tunnel.write(testPacket(2))))
    }

    @Test
    fun expiredSessionStartsOneHandshake() {
        val link = TestLink()
        link.connect()
        advance(200.0)
        val sent = (0 until 50).flatMap { link.a.tunnel.write(testPacket(it)) }
        assertEquals(listOf(1), types(sent))
    }

    @Test
    fun idleTunnelIsSilent() {
        val link = TestLink()
        link.connect()
        link.a.sent.clear()
        link.b.sent.clear()
        link.run(600)
        assertTrue(link.a.sent.isEmpty())
        assertTrue(link.b.sent.isEmpty())
    }

    @Test
    fun receivedDataIsAnsweredWithAKeepalive() {
        val link = TestLink()
        link.connect()
        link.run(60)
        link.b.sent.clear()
        link.write(link.a, testPacket(1))
        link.run(9)
        assertTrue(link.b.sent.isEmpty())
        link.run(2)
        assertEquals(32, link.b.sent.single().size)
        link.run(30)
        assertEquals(1, link.b.sent.size)
    }

    @Test
    fun unansweredDataStartsAHandshakeAfter15Seconds() {
        val link = TestLink()
        link.connect()
        link.run(60)
        link.a.sent.clear()
        link.dropFromA = true
        link.write(link.a, testPacket(1))
        link.run(14)
        assertEquals(0, countOfType(link.a.sent, 1))
        link.run(2)
        assertEquals(1, countOfType(link.a.sent, 1))
    }

    /** Both times count from the first packet that needs an answer, not from the last. */
    @Test
    fun constantTrafficDoesNotPostponeTheTimers() {
        val link = TestLink()
        link.connect()
        link.run(60)
        link.b.sent.clear()
        link.run(12) { link.write(link.a, testPacket(it)) }
        assertEquals(32, link.b.sent.single().size)

        link.run(60)
        link.a.sent.clear()
        link.dropFromA = true
        link.run(17) { link.write(link.a, testPacket(it)) }
        assertEquals(1, countOfType(link.a.sent, 1))
    }

    @Test
    fun sendingDataReplacesTheKeepalive() {
        val link = TestLink()
        link.connect()
        link.run(60)
        link.write(link.a, testPacket(1))
        link.write(link.b, testPacket(2))
        advance(11.0)
        assertTrue(link.b.tunnel.tick().datagrams.isEmpty())
    }

    @Test
    fun newKeepaliveIntervalStartsAtOnce() {
        val link = TestLink(keepalive = 1000)
        link.connect()
        link.run(5)
        link.a.sent.clear()
        link.a.tunnel.persistentKeepalive = 5
        link.run(1)
        assertEquals(1, link.a.sent.size)
        link.run(20)
        assertEquals(5, link.a.sent.size)
    }

    @Test
    fun responderWithAKeepaliveReconnects() {
        val link = TestLink()
        link.connect()
        link.b.tunnel.persistentKeepalive = 10
        link.dropFromA = true
        link.dropFromB = true
        link.run(170)
        link.b.sent.clear()
        link.run(60)
        assertTrue(countOfType(link.b.sent, 1) > 0)
    }

    @Test
    fun persistentKeepaliveConnectsWithoutTraffic() {
        val link = TestLink(keepalive = 25)
        link.run(2)
        assertEquals(1, countOfType(link.a.sent, 1))
        assertNotNull(link.b.tunnel.stats.secondsSinceLastHandshake)
    }

    @Test
    fun persistentKeepaliveNeverStops() {
        val link = TestLink(keepalive = 25)
        link.connect()
        link.a.sent.clear()
        var lastSent = 0
        var longestSilence = 0
        link.run(1200) { second ->
            if (link.a.sent.isNotEmpty()) {
                lastSent = second
                link.a.sent.clear()
            }
            longestSilence = maxOf(longestSilence, second - lastSent)
        }
        assertTrue(longestSilence <= 26, "$longestSilence")
        link.write(link.b, testPacket(1))
        assertEquals(listOf(1), tags(link.a.delivered))
    }

    @Test
    fun persistentKeepaliveReconnectsAfterAnOutage() {
        val link = TestLink(keepalive = 25)
        link.connect()
        link.dropFromA = true
        link.dropFromB = true
        link.run(900)
        link.dropFromA = false
        link.dropFromB = false
        link.run(30)
        assertTrue(link.b.tunnel.stats.secondsSinceLastHandshake!! < 31)
    }

    @Test
    fun responderStartsAHandshakeIfTheSessionIsNeverConfirmed() {
        val link = TestLink()
        assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
        // Has to wait: the response may have been lost.
        assertTrue(link.b.tunnel.write(testPacket(1)).isEmpty())
        advance(4.0)
        assertTrue(link.b.tunnel.tick().datagrams.isEmpty())
        advance(2.0)
        assertEquals(listOf(1), types(link.b.tunnel.tick().datagrams))
    }

    @Test
    fun responderSendsQueuedPacketsOnceTheSessionIsConfirmed() {
        val link = TestLink()
        val response = link.b.read(link.a.tunnel.forceHandshake().single()).datagrams
        assertTrue(link.b.tunnel.write(testPacket(1)).isEmpty())
        assertTrue(link.b.tunnel.write(testPacket(2)).isEmpty())
        link.send(link.b, response)
        assertEquals(listOf(1, 2), tags(link.a.delivered))
    }

    @Test
    fun forcedHandshakeHasItsOwn90Seconds() {
        val link = TestLink()
        link.a.tunnel.forceHandshake()
        advance(89.0)
        val initiation = link.a.tunnel.forceHandshake().single()
        advance(2.0)
        assertFalse(link.a.tunnel.tick().hasGivenUp)
        val response = link.b.read(initiation).datagrams.single()
        assertAnswer(4, link.a.read(response))
    }

    /** Handshakes get lost, but the session still works: that is no reason to end it. */
    @Test
    fun doesNotGiveUpWhileThePeerIsHeard() {
        val link = TestLink()
        link.connect()
        link.a.tunnel.forceHandshake()
        for (second in 0 until 150) {
            advance(1.0)
            assertFalse(link.a.tunnel.tick().hasGivenUp)
            link.write(link.b, testPacket(second))
        }
        assertEquals(150, link.a.delivered.size)
    }

    @Test
    fun keepaliveIntervalDoesNotInterruptTheHandshakeOfThePeer() {
        val link = TestLink()
        link.b.tunnel.persistentKeepalive = 1
        assertEquals(1, link.b.tunnel.persistentKeepalive)
        assertAnswer(2, link.b.read(link.a.tunnel.forceHandshake().single()))
        advance(2.0)
        assertTrue(link.b.tunnel.tick().datagrams.isEmpty())
        advance(3.0)
        assertEquals(listOf(1), types(link.b.tunnel.tick().datagrams))
    }

    @Test
    fun shortKeepaliveIntervalDoesNotPreventRekeying() {
        val link = TestLink(keepalive = 1)
        link.connect()
        link.run(130)
        assertEquals(2, countOfType(link.a.sent, 1))
    }

    // Threads

    /** A nonce that is used twice gives away the packets. */
    @Test
    fun threadsNeverShareANonce() {
        val link = TestLink()
        link.connect()
        val threads = Executors.newFixedThreadPool(4)
        val work = List(4) { thread ->
            Callable { List(20_000) { link.a.tunnel.write(testPacket(thread * 20_000 + it, 4)).single() } }
        }
        val datagrams = threads.invokeAll(work).flatMap { it.get() }
        threads.shutdown()
        // The keepalive that confirmed the session had counter 0.
        assertEquals((1L..80_000L).toList(), datagrams.map { it.readLong(8) }.sorted())
        val received = datagrams.sortedBy { it.readLong(8) }.map { link.b.read(it).packet!! }
        assertEquals((0 until 80_000).toList(), tags(received).sorted())
    }

    @Test
    fun threadsNeverAcceptTheSameDatagram() {
        val link = TestLink()
        link.connect()
        val datagrams = List(20_000) { link.a.tunnel.write(testPacket(it, 4)).single() }
        val threads = Executors.newFixedThreadPool(4)
        val work = List(4) { Callable { datagrams.count { link.b.read(it).packet != null } } }
        assertEquals(20_000, threads.invokeAll(work).sumOf { it.get() })
        threads.shutdown()
    }

    /** All of these look at the clock, so that is a place to check for the lock. */
    @Test
    fun everyFunctionHoldsTheLock() {
        val link = TestLink()
        link.connect()
        val tunnel = link.a.tunnel
        val datagram = link.b.tunnel.write(testPacket(1)).single()
        val lock = field(tunnel, "lock").get(tunnel)
        var calls = 0
        Clock.testClock = {
            calls++
            assertTrue(Thread.holdsLock(lock))
            1000.0
        }
        val functions = listOf<() -> Unit>(
            { tunnel.write(testPacket(1)) }, { tunnel.read(null, datagram) }, { tunnel.tick() },
            { tunnel.forceHandshake() }, { tunnel.stats },
        )
        for (function in functions) {
            calls = 0
            function()
            assertTrue(calls > 0)
        }
    }

    @Test
    fun allFunctionsFromManyThreads() {
        val link = TestLink()
        val threads = Executors.newFixedThreadPool(6)
        // Both ways at once, with handshakes in between. Nobody waits for anybody, so
        // this would also show a deadlock.
        val work = listOf(link.a, link.b).flatMap { peer ->
            val other = link.other(peer)
            fun deliver(receiver: TestPeer, datagrams: List<ByteArray>) {
                for (datagram in datagrams) {
                    deliver(link.other(receiver), receiver.read(datagram).datagrams)
                }
            }
            listOf(
                Callable { repeat(3000) { deliver(other, peer.tunnel.write(testPacket(it))) } },
                Callable { repeat(200) { deliver(other, peer.tunnel.forceHandshake()) } },
                Callable { repeat(3000) { deliver(other, peer.tunnel.tick().datagrams); peer.tunnel.stats } },
            )
        }
        threads.invokeAll(work).forEach { it.get() }
        threads.shutdown()
        advance(2.0)
        link.connect()
        link.write(link.a, testPacket(1))
        link.write(link.b, testPacket(2))
        assertEquals(listOf(1), tags(link.b.delivered))
        assertEquals(listOf(2), tags(link.a.delivered))
    }
}
