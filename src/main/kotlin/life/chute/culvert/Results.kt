// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

/** What [Tunnel.read] made of a datagram. */
public class ReadResult internal constructor(
    /** An IPv4 or IPv6 packet from the peer, to pass on. Check its source address first. */
    public val packet: ByteArray? = null,

    /** Datagrams to send to the peer, in this order. */
    public val datagrams: List<ByteArray> = emptyList(),

    /**
     * A datagram to send to the sender of the one that was read. That may be anyone,
     * so do not take the sender's address for the peer's.
     */
    public val cookieReply: ByteArray? = null,

    /**
     * Whether the datagram is new and really from the peer. Only then may its sender's
     * address replace the peer's. No other field says the same.
     */
    public val isAuthentic: Boolean = false,

    /** Why the datagram was dropped, or null if it was used or answered with [cookieReply]. */
    public val rejection: Rejection? = null,
)

/** Why [Tunnel.read] dropped a datagram. */
public enum class Rejection {
    /**
     * Malformed, replayed, not authentic or not for one of the current sessions. Normal
     * on an open UDP port.
     */
    INVALID,

    /** A handshake message that the peer has not sent, or not for this handshake. */
    HANDSHAKE,

    /** Too many handshake messages: from this source, or in total if it is not known. */
    RATE_LIMIT,
}

/** What [Tunnel.tick] had to do. */
public class TickResult internal constructor(
    /** Datagrams to send to the peer, in this order. */
    public val datagrams: List<ByteArray> = emptyList(),

    /**
     * The peer has not answered for too long. Queued packets are gone, and the next
     * [Tunnel.write] starts over. Sessions that are not too old yet still accept what the
     * peer sends.
     */
    public val hasGivenUp: Boolean = false,
)

public class TunnelStats internal constructor(
    /** Payload bytes, without WireGuard overhead. */
    public val sentBytes: Long,
    /** Payload bytes, without WireGuard overhead. */
    public val receivedBytes: Long,
    /** Handshake initiations sent. */
    public val handshakeAttempts: Long,
    /** null if there was no handshake yet. */
    public val secondsSinceLastHandshake: Double?,
    /** In seconds. null if we have not started a handshake that was answered. */
    public val lastRoundTripTime: Double?,
    /** Estimated share of the peer's packets that did not arrive, 0 to 1. */
    public val estimatedLoss: Double,
)
