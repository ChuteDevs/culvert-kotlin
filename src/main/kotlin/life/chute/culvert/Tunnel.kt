// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import java.net.InetAddress

/**
 * One WireGuard peer: the handshake, its sessions and its timers.
 *
 * Culvert does no I/O. You hand it IP packets and UDP datagrams, and it hands back
 * datagrams to send and IP packets to deliver.
 *
 * All members can be used from any thread. Arrays are neither changed nor kept.
 *
 * @param privateKey our private key, 32 raw bytes
 * @param peerPublicKey the peer's public key, 32 raw bytes
 * @param presharedKey 32 raw bytes, or null for none
 * @param persistentKeepalive interval in seconds, or 0 for none
 * @param index a number from 0 to 0xffffff that tells this tunnel apart from others on
 *   the same socket. See [read].
 * @param obfuscation AmneziaWG parameters, or null for WireGuard
 * @throws IllegalArgumentException if a parameter is not valid
 */
public class Tunnel @JvmOverloads constructor(
    privateKey: ByteArray,
    peerPublicKey: ByteArray,
    presharedKey: ByteArray? = null,
    persistentKeepalive: Int = 0,
    private val index: Int = 0,
    obfuscation: Obfuscation? = null,
) {
    /** For everything below. Two calls at once could use the same nonce twice. */
    private val lock = Any()

    private val peerPublicKey = peerPublicKey.copyOf()
    private val obfuscation = obfuscation?.takeIf { it.isEnabled }
    private var handshakeCounter = 0

    private var handshake: Handshake
    private var rateLimiter: RateLimiter
    private val timers = Timers(persistentKeepalive)

    /** The last sessions, all of which can still receive. */
    private val sessions = arrayOfNulls<Session>(SESSION_COUNT)
    private var nextSlot = 0

    /**
     * The session that we send with. One that the peer started becomes current when the
     * peer has used it: until then our response may have been lost.
     */
    private var current: Session? = null

    /** Packets that wait for a session. There are none while [current] is usable. */
    private val queue = ArrayDeque<ByteArray>()

    private var sentBytes = 0L
    private var receivedBytes = 0L
    private var handshakeAttempts = 0L
    private var lastHandshakeAt: Double? = null
    private var lastRoundTripTime: Double? = null

    init {
        require(index in 0..0xffffff) { "the index must be from 0 to 0xffffff" }
        requireKeepalive(persistentKeepalive)
        requireKey("peer's public key", peerPublicKey)
        handshake = makeHandshake(privateKey, presharedKey)
        rateLimiter = RateLimiter(Crypto.publicKey(privateKey))
    }

    /** Interval in seconds, or 0 for none. */
    public var persistentKeepalive: Int
        get() = synchronized(lock) { timers.persistentKeepalive }
        set(seconds) {
            requireKeepalive(seconds)
            synchronized(lock) { timers.persistentKeepalive = seconds }
        }

    public val stats: TunnelStats
        get() = synchronized(lock) {
            TunnelStats(
                sentBytes, receivedBytes, handshakeAttempts,
                lastHandshakeAt?.let { Clock.now() - it }, lastRoundTripTime, estimateLoss(),
            )
        }

    /**
     * Replace our private key and the preshared key. Ends all sessions and drops queued
     * packets.
     *
     * @param presharedKey 32 raw bytes, or null for none from now on
     * @throws IllegalArgumentException if a key is not valid. The tunnel is unchanged
     *   in that case.
     */
    public fun setPrivateKey(privateKey: ByteArray, presharedKey: ByteArray?) {
        val newHandshake = makeHandshake(privateKey, presharedKey)
        val newLimiter = RateLimiter(Crypto.publicKey(privateKey))
        synchronized(lock) {
            forgetEverything()
            newHandshake.continueTimestampsOf(handshake)
            handshake = newHandshake
            rateLimiter = newLimiter
        }
    }

    /**
     * Encrypt an IP packet for the peer.
     *
     * Without a session the packet is queued (up to 256 packets), and the result may be
     * a handshake initiation instead. An empty packet makes a keepalive.
     *
     * @return datagrams to send to the peer, in this order
     */
    @JvmOverloads
    public fun write(packet: ByteArray, offset: Int = 0, length: Int = packet.size - offset): List<ByteArray> {
        requireRange(packet, offset, length)
        require(length <= MAX_PACKET_SIZE) { "a packet cannot be longer than $MAX_PACKET_SIZE bytes" }
        return synchronized(lock) {
            val session = current
            if (session != null && session.isUsable) {
                listOf(encrypt(session, packet, offset, length))
            } else {
                if (length > 0 && queue.size < QUEUE_LIMIT) {
                    queue.addLast(packet.copyOfRange(offset, offset + length))
                }
                if (canStartHandshake) startHandshake() else emptyList()
            }
        }
    }

    /**
     * Process a UDP datagram.
     *
     * Culvert does not know the peer's allowed IPs. Check the source address of every
     * packet that this returns before you use it.
     *
     * If several tunnels share a socket, the message says which one it is for. After the
     * random prefix, if there is one, a response has a little-endian 32-bit number at
     * offset 8, and a cookie reply or transport message at offset 4. The upper 24 bits
     * are the tunnel's index. An initiation has no such number: try each tunnel until
     * one returns no [ReadResult.rejection]. That also works for all other datagrams, and
     * it is the only way if [Obfuscation] makes the message types hard to tell apart.
     *
     * @param source the sender's address. Under load, Culvert uses it to tell senders
     *   apart and to answer with a cookie. null if you do not know it. Then 100 forged
     *   messages per second, which take nothing but our public key, keep every handshake
     *   from completing.
     */
    @JvmOverloads
    public fun read(
        source: InetAddress?, datagram: ByteArray, offset: Int = 0, length: Int = datagram.size - offset,
    ): ReadResult {
        requireRange(datagram, offset, length)
        return synchronized(lock) {
            var result = ReadResult(rejection = Rejection.INVALID)
            for (type in MessageType.all) {
                if (obfuscation.matches(type, datagram, offset, length)) {
                    val start = offset + obfuscation.prefixLengthFor(type)
                    result = readMessage(type, datagram, start, offset + length, source)
                    // Otherwise it may still be another type. Data can look like a
                    // handshake message if h1 to h3 are ranges.
                    if (result.isAuthentic || result.rejection != Rejection.INVALID) {
                        break
                    }
                }
            }
            result
        }
    }

    /**
     * Run the timers: handshake retries, rekeying, keepalives and expiry. Call this a few
     * times per second, for example every 250 ms.
     */
    public fun tick(): TickResult = synchronized(lock) {
        discardOldKeys()

        // Packets can still be waiting here when the peer has never used a session that
        // it had started.
        val session = current
        val isStuck = session == null && queue.isNotEmpty()
        if (canStartHandshake && (isStuck || session?.shouldRekey == true)) {
            return TickResult(startHandshake())
        }

        when (timers.nextEvent(hasSession = session != null, handshake.isInProgress)) {
            TimerEvent.GIVE_UP -> {
                stopSending()
                TickResult(hasGivenUp = true)
            }
            TimerEvent.SEND_INITIATION -> TickResult(startHandshake())
            TimerEvent.SEND_KEEPALIVE -> TickResult(listOf(makeKeepalive(session!!)))
            TimerEvent.NONE -> TickResult()
        }
    }

    /**
     * Start a handshake now, for example after a network change. The peer has 90 seconds
     * to answer from here on.
     *
     * @return datagrams to send to the peer, in this order
     */
    public fun forceHandshake(): List<ByteArray> = synchronized(lock) {
        timers.handshakeStarted()
        startHandshake()
    }

    // Everything below needs the lock.

    private fun makeHandshake(privateKey: ByteArray, presharedKey: ByteArray?): Handshake {
        requireKey("private key", privateKey)
        presharedKey?.let { requireKey("preshared key", it) }
        return Handshake(privateKey.copyOf(), peerPublicKey, presharedKey?.copyOf(), obfuscation)
    }

    private fun forgetEverything() {
        sessions.fill(null)
        stopSending()
    }

    /**
     * Drop what is waiting, and send nothing until there is a reason again. The sessions
     * can still receive: maybe the peer could not reach us either, and then it still has
     * them. The one that it uses becomes current again.
     */
    private fun stopSending() {
        current = null
        queue.clear()
        handshake.cancel()
        timers.reset()
    }

    private fun discardOldKeys() {
        for (i in sessions.indices) {
            if ((sessions[i]?.age ?: 0.0) >= REJECT_AFTER_TIME) {
                sessions[i] = null
            }
        }
        if (current?.isUsable == false) {
            current = null
        }
        handshake.discardOldInitiation()
    }

    /** Newer sessions count more: each has three times the weight of the one before it. */
    private fun estimateLoss(): Double {
        var weight = 9.0
        var sum = 0.0
        var totalWeight = 0.0
        for (i in 1..SESSION_COUNT) {
            val session = sessions[(nextSlot + SESSION_COUNT - i) % SESSION_COUNT]
            if (session == null || session.expectedPackets == 0L) {
                continue
            }
            sum += weight * (1 - session.receivedPackets.toDouble() / session.expectedPackets)
            totalWeight += weight
            weight /= 3
        }
        return if (totalWeight == 0.0) 0.0 else sum / totalWeight
    }

    // Sending

    private fun encrypt(session: Session, packet: ByteArray, offset: Int, length: Int): ByteArray {
        val prefixLength = obfuscation.prefixLengthFor(MessageType.TRANSPORT)
        val header = obfuscation.headerFor(MessageType.TRANSPORT)
        val datagram = session.encrypt(packet, offset, length, header, prefixLength)
        if (prefixLength > 0) {
            Crypto.randomBytes(prefixLength).copyInto(datagram)
        }
        timers.messageSent(hasData = length > 0)
        sentBytes += length
        return datagram
    }

    private fun makeKeepalive(session: Session) = encrypt(session, ByteArray(0), 0, 0)

    /** Encrypt the packets that were waiting for a session, if there is one now. */
    private fun drainQueue(): List<ByteArray> {
        val session = current
        if (queue.isEmpty() || session == null || !session.isUsable) {
            return emptyList()
        }
        return queue.map { encrypt(session, it, 0, it.size) }.also { queue.clear() }
    }

    private fun addPrefix(type: MessageType, message: ByteArray): ByteArray {
        val length = obfuscation.prefixLengthFor(type)
        return if (length == 0) message else Crypto.randomBytes(length) + message
    }

    // Handshake

    /** Whether we may start one that nobody asked for explicitly. */
    private val canStartHandshake: Boolean get() = !handshake.isInProgress && timers.canStartHandshake

    /** Start a handshake, or send another initiation for the one in progress. */
    private fun startHandshake(): List<ByteArray> {
        if (!handshake.isInProgress) {
            timers.handshakeStarted()
        }
        val initiation = handshake.makeInitiation(nextLocalIndex())
        timers.initiationSent()
        handshakeAttempts++
        return (obfuscation?.makePreludes() ?: emptyList()) + addPrefix(MessageType.INITIATION, initiation)
    }

    /** Different for each handshake, so that a late message finds its own session. */
    private fun nextLocalIndex(): Int {
        while (true) {
            handshakeCounter = (handshakeCounter + 1) and 0xff
            val localIndex = (index shl 8) or handshakeCounter
            if (findSession(localIndex) == null && !handshake.isWaitingWith(localIndex)) {
                return localIndex
            }
        }
    }

    private fun findSession(localIndex: Int) = sessions.firstOrNull { it?.localIndex == localIndex }

    private fun addSession(session: Session) {
        if (current != null && sessions[nextSlot] === current) {
            nextSlot = (nextSlot + 1) % SESSION_COUNT
        }
        sessions[nextSlot] = session
        nextSlot = (nextSlot + 1) % SESSION_COUNT
        lastHandshakeAt = Clock.now()
    }

    // Receiving

    private fun readMessage(
        type: MessageType, datagram: ByteArray, start: Int, end: Int, source: InetAddress?,
    ): ReadResult = when (type) {
        MessageType.INITIATION, MessageType.RESPONSE ->
            readHandshake(type, datagram.copyOfRange(start, end), source)

        // Anyone who sees our initiation and knows the peer's public key can make one, so
        // this is never authentic.
        MessageType.COOKIE_REPLY -> {
            val isValid = handshake.readCookieReply(datagram.copyOfRange(start, end))
            ReadResult(rejection = if (isValid) null else Rejection.INVALID)
        }

        MessageType.TRANSPORT -> readTransport(datagram, start, end - start)
    }

    private fun readHandshake(type: MessageType, message: ByteArray, source: InetAddress?): ReadResult =
        when (val verdict = rateLimiter.check(message, source)) {
            Verdict.Accept ->
                if (type == MessageType.INITIATION) readInitiation(message) else readResponse(message)
            Verdict.Reject -> ReadResult(rejection = Rejection.INVALID)
            Verdict.Limit -> ReadResult(rejection = Rejection.RATE_LIMIT)
            is Verdict.ReplyWithCookie -> {
                verdict.message.writeInt(0, obfuscation.headerFor(MessageType.COOKIE_REPLY))
                ReadResult(cookieReply = addPrefix(MessageType.COOKIE_REPLY, verdict.message))
            }
        }

    private fun readInitiation(message: ByteArray): ReadResult {
        val response = handshake.respondTo(message, ::nextLocalIndex)
            ?: return ReadResult(rejection = Rejection.HANDSHAKE)
        addSession(response.session)
        timers.messageReceived(hasData = false)
        timers.responseSent()
        return ReadResult(
            datagrams = listOf(addPrefix(MessageType.RESPONSE, response.message)),
            isAuthentic = true,
        )
    }

    private fun readResponse(message: ByteArray): ReadResult {
        val completed = handshake.readResponse(message)
            ?: return ReadResult(rejection = Rejection.HANDSHAKE)
        addSession(completed.session)
        current = completed.session
        lastRoundTripTime = completed.roundTripTime
        timers.messageReceived(hasData = false)
        // The peer cannot use the session before it has received something in it.
        val datagrams = drainQueue().ifEmpty { listOf(makeKeepalive(completed.session)) }
        return ReadResult(datagrams = datagrams, isAuthentic = true)
    }

    private fun readTransport(datagram: ByteArray, offset: Int, length: Int): ReadResult {
        val session = findSession(datagram.readInt(offset + 4))
        val padded = session?.decrypt(datagram, offset, length)
            ?: return ReadResult(rejection = Rejection.INVALID)

        if (session.createdAt > (current?.createdAt ?: Double.NEGATIVE_INFINITY)) {
            current = session
        }
        timers.messageReceived(hasData = padded.isNotEmpty())
        val datagrams = drainQueue()
        if (padded.isEmpty()) {
            return ReadResult(datagrams = datagrams, isAuthentic = true)
        }
        val packet = removePadding(padded)
            ?: return ReadResult(datagrams = datagrams, isAuthentic = true, rejection = Rejection.INVALID)
        receivedBytes += packet.size
        return ReadResult(packet, datagrams, isAuthentic = true)
    }

    /** Peers may pad packets. The IP header has the real length. null if it makes no sense. */
    private fun removePadding(packet: ByteArray): ByteArray? {
        val version = packet[0].toInt() and 0xff shr 4
        val length = when {
            version == 4 && packet.size >= 20 -> packet.readBigEndianShort(2).takeIf { it >= 20 }
            version == 6 && packet.size >= 40 -> 40 + packet.readBigEndianShort(4)
            else -> null
        }
        return when {
            length == null || length > packet.size -> null
            length == packet.size -> packet
            else -> packet.copyOf(length)
        }
    }

    private fun requireKeepalive(seconds: Int) {
        require(seconds in 0..65535) { "the keepalive interval must be from 0 to 65535 seconds" }
    }
}
