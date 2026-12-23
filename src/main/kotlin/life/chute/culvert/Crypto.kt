// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.digests.Blake2sDigest
import org.bouncycastle.crypto.engines.ChaChaEngine
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.experimental.xor
import kotlin.random.Random
import kotlin.random.asKotlinRandom

/** The primitives of WireGuard. All of them come from Bouncy Castle. */
internal object Crypto {
    private val secureRandom = SecureRandom()
    val random: Random = secureRandom.asKotlinRandom()

    fun randomBytes(length: Int): ByteArray = ByteArray(length).also(secureRandom::nextBytes)

    /** In constant time. */
    fun equal(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun generatePrivateKey(): ByteArray = ByteArray(KEY_SIZE).also { X25519.generatePrivateKey(secureRandom, it) }

    fun publicKey(privateKey: ByteArray): ByteArray =
        ByteArray(KEY_SIZE).also { X25519.scalarMultBase(privateKey, 0, it, 0) }

    /** null if the result is all zero, which means that the public key is not usable. */
    fun sharedSecret(privateKey: ByteArray, publicKey: ByteArray): ByteArray? {
        val secret = ByteArray(KEY_SIZE)
        return if (X25519.calculateAgreement(privateKey, 0, publicKey, 0, secret, 0)) secret else null
    }

    /** BLAKE2s-256 of [a] followed by [b]. */
    fun hash(a: ByteArray, b: ByteArray): ByteArray {
        val digest = Blake2sDigest(256)
        digest.update(a, 0, a.size)
        digest.update(b, 0, b.size)
        return ByteArray(32).also { digest.doFinal(it, 0) }
    }

    /** Keyed BLAKE2s-128 of the first [length] bytes. */
    fun mac(key: ByteArray, data: ByteArray, length: Int = data.size): ByteArray {
        val digest = Blake2sDigest(key, MAC_SIZE, null, null)
        digest.update(data, 0, length)
        return ByteArray(MAC_SIZE).also { digest.doFinal(it, 0) }
    }

    /** HMAC-BLAKE2s-256 with a 32-byte key. */
    fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        fun pad(value: Byte) = ByteArray(64) { if (it < key.size) key[it] xor value else value }
        return hash(pad(0x5c), hash(pad(0x36), data))
    }

    /** HKDF with [count] outputs. */
    fun deriveKeys(key: ByteArray, data: ByteArray, count: Int): List<ByteArray> {
        val secret = hmac(key, data)
        val keys = ArrayList<ByteArray>(count)
        var last = ByteArray(0)
        for (number in 1..count) {
            last = hmac(secret, last + number.toByte())
            keys.add(last)
        }
        return keys
    }

    /** XChaCha20-Poly1305, which only cookies use. */
    fun sealCookie(key: ByteArray, nonce: ByteArray, cookie: ByteArray, mac1: ByteArray): ByteArray {
        val sealed = ByteArray(cookie.size + TAG_SIZE)
        val cipher = cookieCipher(true, key, nonce, mac1)
        val written = cipher.processBytes(cookie, 0, cookie.size, sealed, 0)
        cipher.doFinal(sealed, written)
        return sealed
    }

    fun openCookie(key: ByteArray, nonce: ByteArray, sealed: ByteArray, mac1: ByteArray): ByteArray? {
        val cookie = ByteArray(sealed.size - TAG_SIZE)
        val cipher = cookieCipher(false, key, nonce, mac1)
        return try {
            val written = cipher.processBytes(sealed, 0, sealed.size, cookie, 0)
            cipher.doFinal(cookie, written)
            cookie
        } catch (_: InvalidCipherTextException) {
            null
        }
    }

    private fun cookieCipher(isSealing: Boolean, key: ByteArray, nonce: ByteArray, mac1: ByteArray): ChaCha20Poly1305 {
        val subkey = KeyParameter(hChaCha20(key, nonce))
        val shortNonce = ByteArray(12).also { nonce.copyInto(it, 4, 16, 24) }
        return ChaCha20Poly1305().apply { init(isSealing, AEADParameters(subkey, TAG_SIZE * 8, shortNonce, mac1)) }
    }

    /** Makes a key from [key] and the first 16 bytes of [nonce]. */
    fun hChaCha20(key: ByteArray, nonce: ByteArray): ByteArray {
        val input = IntArray(16)
        "expand 32-byte k".toByteArray().let { for (i in 0 until 4) input[i] = it.readInt(i * 4) }
        for (i in 0 until 8) input[4 + i] = key.readInt(i * 4)
        for (i in 0 until 4) input[12 + i] = nonce.readInt(i * 4)
        val output = IntArray(16)
        ChaChaEngine.chachaCore(20, input, output)
        // The core adds its input at the end. HChaCha20 does not have that step.
        return ByteArray(32).also {
            for (i in 0 until 4) {
                it.writeInt(i * 4, output[i] - input[i])
                it.writeInt(16 + i * 4, output[12 + i] - input[12 + i])
            }
        }
    }
}

/** ChaCha20-Poly1305 with one key. */
internal class Cipher(key: ByteArray) {
    private val key = KeyParameter(key)
    private val cipher = ChaCha20Poly1305()

    /** Writes [length] + 16 bytes to [out]. */
    fun seal(
        counter: Long, plaintext: ByteArray, offset: Int, length: Int,
        out: ByteArray, outOffset: Int, additional: ByteArray? = null,
    ) {
        cipher.init(true, parameters(counter, additional))
        val written = cipher.processBytes(plaintext, offset, length, out, outOffset)
        cipher.doFinal(out, outOffset + written)
    }

    /** null if the data is not authentic. [length] includes the tag. */
    fun open(counter: Long, sealed: ByteArray, offset: Int, length: Int, additional: ByteArray? = null): ByteArray? {
        val plaintext = ByteArray(length - TAG_SIZE)
        cipher.init(false, parameters(counter, additional))
        return try {
            val written = cipher.processBytes(sealed, offset, length, plaintext, 0)
            cipher.doFinal(plaintext, written)
            plaintext
        } catch (_: InvalidCipherTextException) {
            null
        }
    }

    private fun parameters(counter: Long, additional: ByteArray?) =
        AEADParameters(key, TAG_SIZE * 8, ByteArray(12).also { it.writeLong(4, counter) }, additional)
}
