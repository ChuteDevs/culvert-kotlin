// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

/** The running chaining key and transcript hash. */
private class NoiseState(var chainingKey: ByteArray, var hash: ByteArray) {
    fun copy() = NoiseState(chainingKey, hash)

    fun mixHash(data: ByteArray) {
        hash = Crypto.hash(hash, data)
    }

    /** Returns a key for the next [seal] or [open]. */
    fun mixKey(secret: ByteArray): ByteArray {
        val (chainingKey, key) = Crypto.deriveKeys(chainingKey, secret, 2)
        this.chainingKey = chainingKey
        return key
    }

    fun mixEphemeral(publicKey: ByteArray) {
        mixHash(publicKey)
        mixKey(publicKey)
    }

    /** null if the public key is not usable. */
    fun mixSharedSecret(privateKey: ByteArray, publicKey: ByteArray): ByteArray? =
        Crypto.sharedSecret(privateKey, publicKey)?.let(::mixKey)

    fun mixPresharedKey(presharedKey: ByteArray): ByteArray {
        val (chainingKey, temporary, key) = Crypto.deriveKeys(chainingKey, presharedKey, 3)
        this.chainingKey = chainingKey
        mixHash(temporary)
        return key
    }

    fun seal(key: ByteArray, plaintext: ByteArray): ByteArray {
        val sealed = ByteArray(plaintext.size + TAG_SIZE)
        Cipher(key).seal(0, plaintext, 0, plaintext.size, sealed, 0, hash)
        mixHash(sealed)
        return sealed
    }

    fun open(key: ByteArray, sealed: ByteArray): ByteArray? {
        val plaintext = Cipher(key).open(0, sealed, 0, sealed.size, hash) ?: return null
        mixHash(sealed)
        return plaintext
    }

    companion object {
        private val initialKey =
            Crypto.hash("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray(), ByteArray(0))
        private val initialHash = Crypto.hash(initialKey, "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray())

        fun start(responderPublicKey: ByteArray) =
            NoiseState(initialKey, initialHash).apply { mixHash(responderPublicKey) }
    }
}

// Initiation: type 4, sender 4, ephemeral 32, static 32+16, timestamp 12+16, macs 32
private const val INITIATION_EPHEMERAL = 8
private const val INITIATION_STATIC = 40
private const val INITIATION_TIMESTAMP = 88
private const val INITIATION_MACS = 116

// Response: type 4, sender 4, receiver 4, ephemeral 32, empty 0+16, macs 32
private const val RESPONSE_EPHEMERAL = 12
private const val RESPONSE_EMPTY = 44
private const val RESPONSE_MACS = 60

// Cookie reply: type 4, receiver 4, nonce 24, cookie 16+16
private const val COOKIE_NONCE = 8
private const val COOKIE_SEALED = 32

/** 1970 in TAI64, with the 10 seconds between TAI and UTC at that time. */
private const val TAI64_EPOCH = 0x400000000000000aL

/** Big-endian, so the byte order is also the time order. */
internal fun compareTimestamps(a: ByteArray, b: ByteArray): Int {
    for (i in 0 until TIMESTAMP_SIZE) {
        val difference = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
        if (difference != 0) {
            return difference
        }
    }
    return 0
}

/**
 * The current time as TAI64N, or one nanosecond after [last] if the clock has not
 * moved past it. Peers ignore an initiation that is not newer than the one before.
 */
internal fun nextTimestamp(last: ByteArray): ByteArray {
    val now = WallClock.now()
    if (compareTimestamps(now, last) > 0) {
        return now
    }
    val seconds = java.lang.Long.reverseBytes(last.readLong(0))
    val nanoseconds = Integer.reverseBytes(last.readInt(8)) + 1
    return if (nanoseconds < 1_000_000_000) timestamp(seconds, nanoseconds) else timestamp(seconds + 1, 0)
}

private object WallClock {
    private var lastMilliseconds = 0L
    private var calls = 0

    /**
     * Java 8 has no finer clock than milliseconds, so count the calls within one. A new
     * tunnel does not know what the tunnel before it has sent to the same peer.
     */
    @Synchronized
    fun now(): ByteArray {
        val milliseconds = System.currentTimeMillis()
        calls = if (milliseconds == lastMilliseconds) calls + 1 else 0
        lastMilliseconds = milliseconds
        return timestamp(TAI64_EPOCH + milliseconds / 1000, (milliseconds % 1000).toInt() * 1_000_000 + calls)
    }
}

private fun timestamp(seconds: Long, nanoseconds: Int) = ByteArray(TIMESTAMP_SIZE).also {
    it.writeLong(0, java.lang.Long.reverseBytes(seconds))
    it.writeInt(8, Integer.reverseBytes(nanoseconds))
}

/**
 * How long the response may take once we no longer repeat an initiation. While we repeat
 * it, an initiation is one of the last two for at least this long.
 */
private const val LATE_RESPONSE_TIME = 2 * REKEY_TIMEOUT

/** An initiation that waits for a response. */
private class PendingInitiation(val localIndex: Int, val ephemeralPrivateKey: ByteArray, val state: NoiseState) {
    val sentAt = Clock.now()

    /** A response that arrives later is not accepted. */
    var answerBy = sentAt + REKEY_ATTEMPT_TIME
}

internal class HandshakeResponse(val message: ByteArray, val session: Session)

internal class CompletedHandshake(val session: Session, val roundTripTime: Double)

/**
 * Noise_IKpsk2 with one peer. All messages have exactly the size that [MessageType]
 * gives for them; the caller checks that.
 *
 * @throws IllegalArgumentException if the two keys cannot be used together
 */
internal class Handshake(
    private val privateKey: ByteArray,
    private val peerPublicKey: ByteArray,
    presharedKey: ByteArray?,
    private val obfuscation: Obfuscation?,
) {
    private val publicKey = Crypto.publicKey(privateKey)
    private val presharedKey = presharedKey ?: ByteArray(KEY_SIZE)
    private val staticSecret = requireNotNull(Crypto.sharedSecret(privateKey, peerPublicKey)) {
        "the peer's public key is not valid"
    }
    private val mac1Key = Crypto.hash("mac1----".toByteArray(), peerPublicKey)
    private val cookieKey = Crypto.hash("cookie--".toByteArray(), peerPublicKey)

    private var current: PendingInitiation? = null

    /** The one before. Its response may still arrive on a slow network. */
    private var previous: PendingInitiation? = null

    private var lastSentTimestamp = ByteArray(TIMESTAMP_SIZE)
    private var lastReceivedTimestamp = ByteArray(TIMESTAMP_SIZE)

    private var lastSentIndex = 0
    private var lastSentMac1: ByteArray? = null
    private var cookie: ByteArray? = null
    private var cookieReceivedAt = 0.0

    /** We have sent an initiation and are waiting for the response. */
    val isInProgress: Boolean get() = current != null

    /** Stop waiting for a response. */
    fun cancel() {
        current = null
        previous = null
    }

    /** The peer stays the same, so its old initiations must stay invalid. */
    fun continueTimestampsOf(other: Handshake) {
        lastSentTimestamp = other.lastSentTimestamp
        lastReceivedTimestamp = other.lastReceivedTimestamp
    }

    /** Whether a response to [localIndex] may still arrive. */
    fun isWaitingWith(localIndex: Int): Boolean =
        current?.localIndex == localIndex || previous?.localIndex == localIndex

    /** Drop keys of an unanswered initiation that is too old to be answered. */
    fun discardOldInitiation() {
        previous?.let { if (Clock.now() >= it.answerBy) previous = null }
    }

    /** End the handshake, but accept the response to the current initiation for a while. */
    private fun stopRepeating() {
        current?.let { it.answerBy = minOf(it.answerBy, it.sentAt + LATE_RESPONSE_TIME) }
        previous = current
        current = null
    }

    // Initiator

    fun makeInitiation(localIndex: Int): ByteArray {
        val message = ByteArray(MessageType.INITIATION.size)
        val state = NoiseState.start(peerPublicKey)
        val ephemeralPrivateKey = Crypto.generatePrivateKey()
        val ephemeral = Crypto.publicKey(ephemeralPrivateKey)

        message.writeInt(0, obfuscation.headerFor(MessageType.INITIATION))
        message.writeInt(4, localIndex)
        ephemeral.copyInto(message, INITIATION_EPHEMERAL)
        state.mixEphemeral(ephemeral)

        // Cannot be null: the initializer has checked the peer's public key.
        val staticKey = state.mixSharedSecret(ephemeralPrivateKey, peerPublicKey)!!
        state.seal(staticKey, publicKey).copyInto(message, INITIATION_STATIC)

        val timestampKey = state.mixKey(staticSecret)
        lastSentTimestamp = nextTimestamp(lastSentTimestamp)
        state.seal(timestampKey, lastSentTimestamp).copyInto(message, INITIATION_TIMESTAMP)
        addMacs(message, INITIATION_MACS, localIndex)

        // Without a current one, the previous one may still get its response: see
        // stopRepeating.
        previous = current ?: previous
        current = PendingInitiation(localIndex, ephemeralPrivateKey, state)
        return message
    }

    /** null if this does not answer one of our last two initiations, or comes too late. */
    fun readResponse(message: ByteArray): CompletedHandshake? {
        val localIndex = message.readInt(8)
        val pending = current?.takeIf { it.localIndex == localIndex }
            ?: previous?.takeIf { it.localIndex == localIndex }
            ?: return null
        // Held back and delivered later, a response would start a session that the peer
        // may no longer have, and everything we send would be lost in it.
        if (Clock.now() >= pending.answerBy) {
            return null
        }

        val ephemeral = message.copyOfRange(RESPONSE_EPHEMERAL, RESPONSE_EMPTY)
        val state = pending.state.copy()
        state.mixEphemeral(ephemeral)
        state.mixSharedSecret(pending.ephemeralPrivateKey, ephemeral) ?: return null
        state.mixSharedSecret(privateKey, ephemeral) ?: return null
        val key = state.mixPresharedKey(presharedKey)
        state.open(key, message.copyOfRange(RESPONSE_EMPTY, RESPONSE_MACS)) ?: return null

        if (pending === current) {
            current = null
            previous = null
        } else {
            // The peer may have the current one by now, and then it no longer uses this
            // session. So wait for that response too, but do not send another initiation:
            // it would end the next session in the same way.
            stopRepeating()
        }
        val session = makeSession(state, localIndex, peerIndex = message.readInt(4), isInitiator = true)
        return CompletedHandshake(session, Clock.now() - pending.sentAt)
    }

    // Responder

    /**
     * Check an initiation and make the response to it. null if it is not authentic
     * or is a replay. [makeLocalIndex] is called only when it is neither.
     */
    fun respondTo(initiation: ByteArray, makeLocalIndex: () -> Int): HandshakeResponse? {
        val state = NoiseState.start(publicKey)
        val ephemeral = initiation.copyOfRange(INITIATION_EPHEMERAL, INITIATION_STATIC)
        state.mixEphemeral(ephemeral)
        val staticKey = state.mixSharedSecret(privateKey, ephemeral) ?: return null
        val sender = state.open(staticKey, initiation.copyOfRange(INITIATION_STATIC, INITIATION_TIMESTAMP))
        if (sender == null || !Crypto.equal(sender, peerPublicKey)) {
            return null
        }
        val timestampKey = state.mixKey(staticSecret)
        val timestamp = state.open(timestampKey, initiation.copyOfRange(INITIATION_TIMESTAMP, INITIATION_MACS))
        if (timestamp == null || compareTimestamps(timestamp, lastReceivedTimestamp) <= 0) {
            return null
        }
        lastReceivedTimestamp = timestamp

        val response = makeResponse(state, ephemeral, initiation.readInt(4), makeLocalIndex()) ?: return null
        if (current != null) {
            // Both sides have started a handshake. The peer may already be using the
            // session of ours.
            stopRepeating()
        }
        return response
    }

    private fun makeResponse(
        state: NoiseState, peerEphemeral: ByteArray, peerIndex: Int, localIndex: Int,
    ): HandshakeResponse? {
        val message = ByteArray(MessageType.RESPONSE.size)
        val ephemeralPrivateKey = Crypto.generatePrivateKey()
        val ephemeral = Crypto.publicKey(ephemeralPrivateKey)

        message.writeInt(0, obfuscation.headerFor(MessageType.RESPONSE))
        message.writeInt(4, localIndex)
        message.writeInt(8, peerIndex)
        ephemeral.copyInto(message, RESPONSE_EPHEMERAL)
        state.mixEphemeral(ephemeral)
        state.mixSharedSecret(ephemeralPrivateKey, peerEphemeral) ?: return null
        state.mixSharedSecret(ephemeralPrivateKey, peerPublicKey) ?: return null
        val key = state.mixPresharedKey(presharedKey)
        state.seal(key, ByteArray(0)).copyInto(message, RESPONSE_EMPTY)
        addMacs(message, RESPONSE_MACS, localIndex)
        return HandshakeResponse(message, makeSession(state, localIndex, peerIndex, isInitiator = false))
    }

    private fun makeSession(state: NoiseState, localIndex: Int, peerIndex: Int, isInitiator: Boolean): Session {
        val (initiatorKey, responderKey) = Crypto.deriveKeys(state.chainingKey, ByteArray(0), 2)
        return Session(
            sendKey = if (isInitiator) initiatorKey else responderKey,
            receiveKey = if (isInitiator) responderKey else initiatorKey,
            localIndex, peerIndex, isInitiator,
        )
    }

    // Macs and cookies

    /** The macs cover everything before them, so this has to come last. */
    private fun addMacs(message: ByteArray, offset: Int, localIndex: Int) {
        val mac1 = Crypto.mac(mac1Key, message, offset)
        mac1.copyInto(message, offset)
        cookie?.let {
            if (Clock.now() - cookieReceivedAt < COOKIE_LIFETIME) {
                Crypto.mac(it, message, offset + MAC_SIZE).copyInto(message, offset + MAC_SIZE)
            }
        }
        // A cookie reply refers to the message with these two.
        lastSentMac1 = mac1
        lastSentIndex = localIndex
    }

    /** Keep the cookie for our next messages. false if it does not answer our last one. */
    fun readCookieReply(message: ByteArray): Boolean {
        val mac1 = lastSentMac1
        if (mac1 == null || message.readInt(4) != lastSentIndex) {
            return false
        }
        val nonce = message.copyOfRange(COOKIE_NONCE, COOKIE_SEALED)
        val sealed = message.copyOfRange(COOKIE_SEALED, message.size)
        cookie = Crypto.openCookie(cookieKey, nonce, sealed, mac1) ?: return false
        cookieReceivedAt = Clock.now()
        return true
    }
}
