// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

internal enum class TimerEvent {
    NONE,
    SEND_INITIATION,
    SEND_KEEPALIVE,

    /**
     * Our initiations had no answer for [REKEY_ATTEMPT_TIME], and nothing else has
     * come from the peer either.
     */
    GIVE_UP,
}

/**
 * Decides when to send a handshake initiation or a keepalive.
 *
 * This tracks time only. The tunnel reports what happens and asks for the next
 * event on every tick. Rekeying is up to [Session].
 */
internal class Timers(persistentKeepalive: Int) {
    private var giveUpAt = NEVER
    private var nextRetryAt = NEVER
    private var nextHandshakeAt = ALWAYS

    /** First data that we sent since the peer's last message. */
    private var unansweredSince = NEVER

    /** First data that we received since our last message. */
    private var keepaliveOwedSince = NEVER
    private var nextPersistentKeepaliveAt = ALWAYS

    /** Seconds, or 0 for none. */
    var persistentKeepalive = persistentKeepalive
        set(seconds) {
            field = seconds
            nextPersistentKeepaliveAt = ALWAYS
        }

    /**
     * false for [REKEY_TIMEOUT] after an initiation or a response. Otherwise two
     * peers that rekey at the same moment keep replacing each other's handshake.
     */
    val canStartHandshake: Boolean get() = Clock.now() >= nextHandshakeAt

    /** The time to give up counts from here. */
    fun handshakeStarted() {
        giveUpAt = Clock.now() + REKEY_ATTEMPT_TIME
    }

    fun initiationSent() {
        val now = Clock.now()
        nextHandshakeAt = now + REKEY_TIMEOUT
        // Up to 333 ms of jitter, so that two peers do not keep retrying in step.
        nextRetryAt = now + REKEY_TIMEOUT + Crypto.random.nextInt(334) / 1000.0
        keepaliveOwedSince = NEVER
    }

    fun responseSent() {
        nextHandshakeAt = Clock.now() + REKEY_TIMEOUT
        keepaliveOwedSince = NEVER
    }

    /** A transport message was sent. [hasData] unless it is a keepalive. */
    fun messageSent(hasData: Boolean) {
        keepaliveOwedSince = NEVER
        if (hasData) {
            unansweredSince = minOf(unansweredSince, Clock.now())
        }
    }

    /** An authentic message has arrived. */
    fun messageReceived(hasData: Boolean) {
        val now = Clock.now()
        unansweredSince = NEVER
        giveUpAt = now + REKEY_ATTEMPT_TIME
        if (hasData) {
            keepaliveOwedSince = minOf(keepaliveOwedSince, now)
        }
    }

    fun nextEvent(hasSession: Boolean, isInProgress: Boolean): TimerEvent {
        val now = Clock.now()

        if (isInProgress) {
            return when {
                now >= giveUpAt -> TimerEvent.GIVE_UP
                now >= nextRetryAt -> TimerEvent.SEND_INITIATION
                else -> TimerEvent.NONE
            }
        }

        val canStart = canStartHandshake
        if (canStart && now >= unansweredSince + KEEPALIVE_TIMEOUT + REKEY_TIMEOUT) {
            unansweredSince = NEVER
            return TimerEvent.SEND_INITIATION
        }

        if (persistentKeepalive > 0 && now >= nextPersistentKeepaliveAt && (hasSession || canStart)) {
            nextPersistentKeepaliveAt = now + persistentKeepalive
            // Without a session this has to bring one up. Otherwise an idle tunnel
            // would go silent for good once its session ends.
            return if (hasSession) TimerEvent.SEND_KEEPALIVE else TimerEvent.SEND_INITIATION
        }

        if (now >= keepaliveOwedSince + KEEPALIVE_TIMEOUT) {
            keepaliveOwedSince = NEVER
            return if (hasSession) TimerEvent.SEND_KEEPALIVE else TimerEvent.NONE
        }

        return TimerEvent.NONE
    }

    /** Forget everything except the persistent keepalive. */
    fun reset() {
        giveUpAt = NEVER
        nextRetryAt = NEVER
        nextHandshakeAt = ALWAYS
        unansweredSince = NEVER
        keepaliveOwedSince = NEVER
        nextPersistentKeepaliveAt = Clock.now() + persistentKeepalive
    }

    private companion object {
        /** A time that has not come yet, for "this has not happened". */
        const val NEVER = Double.POSITIVE_INFINITY
        const val ALWAYS = Double.NEGATIVE_INFINITY
    }
}
