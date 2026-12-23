// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CryptoTest {
    private val sequence = ByteArray(32) { it.toByte() }

    /** RFC 7693, appendix B, and the first keyed vector of the BLAKE2 reference code. */
    @Test
    fun blake2s() {
        assertEquals(
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
            Crypto.hash("a".toByteArray(), "bc".toByteArray()).toHex(),
        )
        // Computed with Python's hashlib. The length is an input of the hash, so this is
        // not the beginning of the 32-byte result.
        assertEquals("48e21fd86203e903fe110947df1e5719", Crypto.mac(sequence, "culvert".toByteArray()).toHex())
        assertEquals(
            "dc5361f5e70ebfedc1c5fe0e66a4b876",
            Crypto.mac(sequence.copyOf(16), "culvert!".toByteArray(), 7).toHex(),
        )
    }

    /** Computed with Python's hmac and hashlib. */
    @Test
    fun keyDerivation() {
        val data = "culvert".toByteArray()
        assertEquals(
            "887cf271910fdb8cfa25e1928c73cf9ad294f7d6c7f4086e9d686d818c861371",
            Crypto.hmac(sequence, data).toHex(),
        )
        val expected = listOf(
            "2d0ef2c25030e01b17555db16235342b6df74ba260115fbb3c25b88f16c046d9",
            "a5df47335885e03a8d824bce38b0275f9077e778e9a063be2037de787db815f8",
            "883a6b346e5628783cd2c3131e3c188cab2e6c034a1940cbf9f73dc110bedf16",
        )
        for (count in 1..3) {
            assertEquals(expected.take(count), Crypto.deriveKeys(sequence, data, count).map { it.toHex() })
        }
    }

    /** RFC 7748, section 6.1. */
    @Test
    fun keyAgreement() {
        val privateA = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val publicB = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        assertEquals(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            Keys.publicKey(privateA).toHex(),
        )
        assertEquals(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            Crypto.sharedSecret(privateA, publicB)?.toHex(),
        )
        assertNull(Crypto.sharedSecret(privateA, ByteArray(32)))
    }

    @Test
    fun generatedKeysAreClamped() {
        val key = Keys.generatePrivateKey()
        assertEquals(0, key[0].toInt() and 7)
        assertEquals(0x40, key[31].toInt() and 0xc0)
        assertFalse(key.contentEquals(Keys.generatePrivateKey()))
    }

    /** Computed with libsodium, with a counter that uses all eight bytes. */
    @Test
    fun chaCha20Poly1305() {
        val cipher = Cipher(sequence)
        val counter = 0x0102030405060708L
        val plaintext = "Culvert".toByteArray()
        val additional = "additional".toByteArray()
        val sealed = ByteArray(plaintext.size + 16 + 2)
        cipher.seal(counter, byteArrayOf(9) + plaintext, 1, plaintext.size, sealed, 2, additional)
        assertEquals("0000" + "b33cc192ce4b9ee369a5ed5139b498527201ed43c014ab", sealed.toHex())
        assertContentEquals(plaintext, cipher.open(counter, sealed, 2, sealed.size - 2, additional))
        assertNull(cipher.open(counter + 1, sealed, 2, sealed.size - 2, additional))
        assertNull(cipher.open(counter, sealed, 2, sealed.size - 2, null))
        sealed[5] = (sealed[5] + 1).toByte()
        assertNull(cipher.open(counter, sealed, 2, sealed.size - 2, additional))
    }

    /** draft-irtf-cfrg-xchacha-03, section 2.2.1, and a cookie sealed with libsodium. */
    @Test
    fun xChaCha20Poly1305() {
        val nonce = hex("000000090000004a0000000031415927") + ByteArray(8) { (it + 1).toByte() }
        assertEquals(
            "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc",
            Crypto.hChaCha20(sequence, nonce).toHex(),
        )
        val cookie = "sixteen bytes ok".toByteArray()
        val mac1 = ByteArray(16) { 7 }
        val sealed = Crypto.sealCookie(sequence, nonce, cookie, mac1)
        assertEquals("c468da089689c82d944382335bb0ad5d7e4c9b649e38ee3ab5ae9ac6a50ae706", sealed.toHex())
        assertContentEquals(cookie, Crypto.openCookie(sequence, nonce, sealed, mac1))
        assertNull(Crypto.openCookie(sequence, nonce, sealed, ByteArray(16)))
    }

    private fun ReplayWindow.take(counter: Long): Boolean = accepts(counter).also { if (it) insert(counter) }

    @Test
    fun replayWindow() {
        val window = ReplayWindow()
        val size = 1024L
        for (counter in listOf(0L, 1L, 63L, 15L)) {
            assertTrue(window.take(counter))
            assertFalse(window.take(counter))
        }
        for (counter in 64 until size + 128) {
            assertTrue(window.take(counter))
            assertFalse(window.take(counter))
        }
        assertTrue(window.take(size * 3))
        for (counter in 0..size * 2) {
            assertFalse(window.take(counter), "$counter")
        }
        for (counter in size * 3 - 1 downTo size * 2 + 1) {
            assertTrue(window.take(counter), "$counter")
            assertFalse(window.take(counter), "$counter")
        }
        val offsets = listOf(70L, 71L, 72L, 197L, 63L)
        assertTrue(offsets.all { window.take(size * 3 + it) })
        assertFalse(offsets.any { window.take(size * 3 + it) })
    }

    /** Compare the window with a simple model for random counters. */
    @Test
    fun replayWindowAgainstModel() {
        val window = ReplayWindow()
        val seen = HashSet<Long>()
        var highest = 0L
        repeat(50000) {
            val ahead = if (Random.nextInt(50) == 0) Random.nextLong(3000) else Random.nextLong(4)
            val back = Random.nextLong(1100)
            val target = highest + ahead
            val counter = if (target > back && Random.nextBoolean()) target - back else target
            val expected = counter !in seen && (counter + 1024 > highest || seen.isEmpty())
            assertEquals(expected, window.take(counter), "$counter with highest $highest")
            if (expected) {
                seen += counter
                highest = maxOf(highest, counter)
            }
        }
    }

    @Test
    fun timestampsAlwaysIncrease() {
        var last = ByteArray(12)
        repeat(1000) {
            val next = nextTimestamp(last)
            assertTrue(compareTimestamps(next, last) > 0)
            last = next
        }
        // The clock was set back. 999999999 nanoseconds carry over into the seconds.
        assertEquals("500000000000010000000000", nextTimestamp(hex("50000000000000ff3b9ac9ff")).toHex())
        // Bytes above 127 are not negative.
        assertTrue(compareTimestamps(hex("4000000000000080" + "00000000"), hex("400000000000007f" + "00000000")) > 0)
        assertNotNull(nextTimestamp(hex("ffffffffffffffff" + "ffffffff")))
    }

    @Test
    fun timestampIsTheCurrentTime() {
        val timestamp = nextTimestamp(ByteArray(12))
        val seconds = java.lang.Long.reverseBytes(timestamp.readLong(0)) - 0x400000000000000aL
        val nanoseconds = Integer.reverseBytes(timestamp.readInt(8))
        assertTrue(nanoseconds in 0 until 1_000_000_000)
        val age = System.currentTimeMillis() - (seconds * 1000 + nanoseconds / 1_000_000)
        assertTrue(age in 0..1000, "$age ms")
    }

    /** All other tests replace the clock. */
    @Test
    fun clockCountsSeconds() {
        val start = Clock.now()
        Thread.sleep(50)
        assertTrue(Clock.now() - start in 0.04..5.0)
    }

    @Test
    fun numbersAreLittleEndian() {
        val bytes = ByteArray(14)
        bytes.writeInt(1, 0x81828384.toInt())
        bytes.writeLong(5, 0x8182838485868788uL.toLong())
        assertEquals("00" + "84838281" + "8887868584838281" + "00", bytes.toHex())
        assertEquals(0x81828384.toInt(), bytes.readInt(1))
        assertEquals(0x8182838485868788uL.toLong(), bytes.readLong(5))
        assertEquals(0x8483, bytes.readBigEndianShort(1))
    }
}
