// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

// Numbers from the WireGuard protocol: https://www.wireguard.com/papers/wireguard.pdf

internal const val KEY_SIZE = 32
internal const val TAG_SIZE = 16
internal const val MAC_SIZE = 16
internal const val TIMESTAMP_SIZE = 12

internal const val TRANSPORT_HEADER_SIZE = 16
internal const val TRANSPORT_OVERHEAD = TRANSPORT_HEADER_SIZE + TAG_SIZE

/** [size] is the exact length of the message, or the shortest one for [TRANSPORT]. */
internal enum class MessageType(val number: Int, val size: Int) {
    INITIATION(1, 148),
    RESPONSE(2, 92),
    COOKIE_REPLY(3, 64),
    TRANSPORT(4, TRANSPORT_OVERHEAD);

    fun matchesLength(length: Int): Boolean = if (this == TRANSPORT) length >= size else length == size

    companion object {
        /** `values()` makes a new array on every call. */
        val all: List<MessageType> = values().toList()
    }
}

/** Longest IP packet. */
internal const val MAX_PACKET_SIZE = 65535
/** Longest payload of a UDP datagram. */
internal const val MAX_DATAGRAM_SIZE = 65507

/** Sessions that can receive at the same time. */
internal const val SESSION_COUNT = 8
/** Packets that wait for a session. */
internal const val QUEUE_LIMIT = 256

// Seconds.
internal const val REKEY_AFTER_TIME = 120.0
internal const val REJECT_AFTER_TIME = 180.0
internal const val REKEY_ATTEMPT_TIME = 90.0
internal const val REKEY_TIMEOUT = 5.0
internal const val KEEPALIVE_TIMEOUT = 10.0
internal const val COOKIE_LIFETIME = 120.0

/**
 * WireGuard allows almost 2^64 messages in a session. Half of that is still out of
 * reach, and it fits into a [Long].
 */
internal const val REJECT_AFTER_MESSAGES = Long.MAX_VALUE
