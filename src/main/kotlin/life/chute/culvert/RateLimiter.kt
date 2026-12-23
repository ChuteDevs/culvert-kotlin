// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import java.net.InetAddress

internal sealed class Verdict {
    object Accept : Verdict()

    /** mac1 is wrong: the sender does not know our public key. */
    object Reject : Verdict()

    /** Under load. Send this cookie reply instead of doing the handshake. */
    class ReplyWithCookie(val message: ByteArray) : Verdict()

    /**
     * Too many from this source even with a cookie, or under load without a source
     * to make a cookie for.
     */
    object Limit : Verdict()
}

/** Limits how many handshake messages per second lead to public key operations. */
internal class RateLimiter(publicKey: ByteArray) {
    private val mac1Key = Crypto.hash("mac1----".toByteArray(), publicKey)
    private val cookieKey = Crypto.hash("cookie--".toByteArray(), publicKey)

    private var periodStartedAt = Clock.now()
    private var count = 0
    private val countBySource = HashMap<InetAddress, Int>()

    /** Check an initiation or a response. */
    fun check(message: ByteArray, source: InetAddress?): Verdict {
        val mac1 = message.copyOfRange(message.size - 32, message.size - 16)
        if (!Crypto.equal(Crypto.mac(mac1Key, message, message.size - 32), mac1)) {
            return Verdict.Reject
        }

        if (isUnderLoad(source)) {
            if (source == null) {
                return Verdict.Limit
            }
            // mac2 proves that the sender receives what we send to this address.
            val cookie = Cookies.make(source)
            val mac2 = message.copyOfRange(message.size - 16, message.size)
            if (!Crypto.equal(Crypto.mac(cookie, message, message.size - 16), mac2)) {
                return Verdict.ReplyWithCookie(cookieReply(message, mac1, cookie))
            }
            if (countOf(source) >= SOURCE_LIMIT_WITH_COOKIE) {
                return Verdict.Limit
            }
        }

        count++
        if (source != null) {
            countBySource[source] = countOf(source) + 1
        }
        return Verdict.Accept
    }

    private fun cookieReply(message: ByteArray, mac1: ByteArray, cookie: ByteArray): ByteArray {
        val nonce = Crypto.randomBytes(24)
        val reply = ByteArray(MessageType.COOKIE_REPLY.size)
        reply.writeInt(0, MessageType.COOKIE_REPLY.number)
        message.copyInto(reply, 4, 4, 8)
        nonce.copyInto(reply, 8)
        Crypto.sealCookie(cookieKey, nonce, cookie, mac1).copyInto(reply, 32)
        return reply
    }

    private fun isUnderLoad(source: InetAddress?): Boolean {
        val now = Clock.now()
        if (now - periodStartedAt >= 1.0) {
            periodStartedAt = now
            count = 0
            countBySource.clear()
        }
        return count >= TOTAL_LIMIT || (source != null && countOf(source) >= SOURCE_LIMIT)
    }

    private fun countOf(source: InetAddress) = countBySource[source] ?: 0

    private companion object {
        // Handshake messages per second before a cookie is required.
        const val TOTAL_LIMIT = 100
        const val SOURCE_LIMIT = 10

        /** The most that one source gets, even with a cookie. A peer needs far less. */
        const val SOURCE_LIMIT_WITH_COOKIE = 20
    }
}

/**
 * A cookie only proves that the sender receives what we send to its address. All
 * tunnels make the same one: with a common socket and private key, the sender cannot
 * tell which tunnel has answered, and it keeps only the last cookie.
 */
private object Cookies {
    private var secret = ByteArray(0)
    private var createdAt = Double.NEGATIVE_INFINITY

    @Synchronized
    fun make(source: InetAddress): ByteArray {
        val now = Clock.now()
        if (now < createdAt || now - createdAt >= COOKIE_LIFETIME) {
            secret = Crypto.randomBytes(32)
            createdAt = now
        }
        return Crypto.mac(secret, source.address)
    }
}
