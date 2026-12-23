// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.Structure
import org.junit.jupiter.api.condition.EnabledIfSystemProperty
import java.util.Base64
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The functions of boringtun's wireguard_ffi.h that are needed here. */
@Suppress("FunctionName")
private interface BoringtunLibrary : Library {
    fun new_tunnel(privateKey: String, publicKey: String, presharedKey: String?, keepalive: Short, index: Int): Pointer?
    fun tunnel_free(tunnel: Pointer)
    fun wireguard_write(tunnel: Pointer, data: ByteArray, size: Int, out: ByteArray, outSize: Int): Outcome
    fun wireguard_read(tunnel: Pointer, data: ByteArray, size: Int, out: ByteArray, outSize: Int): Outcome
    fun wireguard_force_handshake(tunnel: Pointer, out: ByteArray, outSize: Int): Outcome
}

/** `struct wireguard_result`. JNA needs it to be public. */
@Structure.FieldOrder("operation", "size")
class Outcome : Structure(), Structure.ByValue {
    @JvmField var operation: Int = 0
    @JvmField var size: Long = 0
}

private const val DONE = 0
private const val TO_NETWORK = 1
private const val TO_TUNNEL_IPV4 = 4

private class Boringtun(library: String) {
    private val functions = Native.load(library, BoringtunLibrary::class.java)
    private val buffer = ByteArray(66000)
    private lateinit var tunnel: Pointer

    fun connectTo(peerPublicKey: ByteArray, privateKey: ByteArray, presharedKey: ByteArray?) {
        fun text(key: ByteArray) = Base64.getEncoder().encodeToString(key)
        tunnel = assertNotNull(
            functions.new_tunnel(text(privateKey), text(peerPublicKey), presharedKey?.let(::text), 0, 2),
        )
    }

    fun close() = functions.tunnel_free(tunnel)

    fun write(packet: ByteArray): ByteArray =
        result(TO_NETWORK, functions.wireguard_write(tunnel, packet, packet.size, buffer, buffer.size))

    fun read(datagram: ByteArray, expected: Int): ByteArray =
        result(expected, functions.wireguard_read(tunnel, datagram, datagram.size, buffer, buffer.size))

    fun forceHandshake(): ByteArray =
        result(TO_NETWORK, functions.wireguard_force_handshake(tunnel, buffer, buffer.size))

    private fun result(expected: Int, outcome: Outcome): ByteArray {
        assertEquals(expected, outcome.operation)
        return buffer.copyOf(outcome.size.toInt())
    }
}

/** Culvert on one side, Cloudflare's boringtun on the other. See interop/run.sh. */
@EnabledIfSystemProperty(named = "boringtun", matches = ".+")
class InteropTest {
    private val theirs = Boringtun(System.getProperty("boringtun"))
    private lateinit var ours: Tunnel

    @Test
    fun weStartTheHandshake() = run(::weConnect)

    @Test
    fun theyStartTheHandshake() = run(::theyConnect)

    @Test
    fun bothStartAtTheSameTime() = run {
        val ourInitiation = ours.forceHandshake().single()
        val theirInitiation = theirs.forceHandshake()
        val ourResponse = ours.read(null, theirInitiation).datagrams.single()
        val theirResponse = theirs.read(ourInitiation, TO_NETWORK)
        val ourKeepalive = ours.read(null, theirResponse).datagrams.single()
        val theirKeepalive = theirs.read(ourResponse, TO_NETWORK)
        theirs.read(ourKeepalive, DONE)
        assertTrue(ours.read(null, theirKeepalive).isAuthentic)
    }

    /**
     * When we are under load, boringtun has to understand our cookie reply and send an
     * initiation that we accept.
     */
    @Test
    fun theyAnswerACookie() = run {
        val source = address("192.0.2.1")
        var replies = 0
        var response = ByteArray(0)
        repeat(20) {
            val result = ours.read(source, theirs.forceHandshake())
            result.cookieReply?.let {
                theirs.read(it, DONE)
                replies++
            }
            result.datagrams.forEach { response = it }
        }
        assertEquals(1, replies)
        assertTrue(ours.read(source, theirs.read(response, TO_NETWORK)).isAuthentic)
    }

    private fun weConnect() {
        val response = theirs.read(ours.forceHandshake().single(), TO_NETWORK)
        theirs.read(ours.read(null, response).datagrams.single(), DONE)
    }

    private fun theyConnect() {
        val response = ours.read(null, theirs.forceHandshake()).datagrams.single()
        assertTrue(ours.read(null, theirs.read(response, TO_NETWORK)).isAuthentic)
    }

    private fun run(connect: () -> Unit) {
        for (presharedKey in listOf(null, Random.nextBytes(32))) {
            val ourKey = Keys.generatePrivateKey()
            val theirKey = Keys.generatePrivateKey()
            ours = Tunnel(ourKey, Keys.publicKey(theirKey), presharedKey, index = 1)
            theirs.connectTo(Keys.publicKey(ourKey), theirKey, presharedKey)
            connect()
            exchangePackets()
            // Replace the session while traffic flows, from both sides.
            repeat(3) {
                weConnect()
                exchangePackets()
                theyConnect()
                exchangePackets()
            }
            theirs.close()
        }
    }

    private fun exchangePackets() {
        for (i in 0 until 2000) {
            val outgoing = testPacket(i, 4 + i % 1400)
            assertContentEquals(outgoing, theirs.read(ours.write(outgoing).single(), TO_TUNNEL_IPV4))
            val incoming = testPacket(i, 4 + i * 7 % 1400)
            val result = ours.read(null, theirs.write(incoming))
            assertContentEquals(incoming, result.packet)
            assertNull(result.rejection)
        }
    }
}
