// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

/** The keys and counters that one handshake produced. */
internal class Session(
    sendKey: ByteArray,
    receiveKey: ByteArray,
    /** The index that the peer puts in messages to us. */
    val localIndex: Int,
    private val peerIndex: Int,
    /** Whether we started the handshake. Only the initiator rekeys. */
    private val isInitiator: Boolean,
) {
    private val sendCipher = Cipher(sendKey)
    private val receiveCipher = Cipher(receiveKey)
    private var sendCounter = 0L
    private val window = ReplayWindow()

    private var hasSentData = false
    private var hasReceivedData = false
    private var hasSentWhenDueForRekey = false

    val createdAt = Clock.now()
    val age: Double get() = Clock.now() - createdAt

    /** Not too old and not out of counters. */
    val isUsable: Boolean get() = age < REJECT_AFTER_TIME && sendCounter < REJECT_AFTER_MESSAGES

    /** Time for the initiator to replace this session, because it was used and is getting old. */
    val shouldRekey: Boolean
        get() {
            if (!isInitiator) {
                return false
            }
            val age = age
            // Keepalives count only when they are sent after the session has become
            // old. Otherwise the one that confirms the handshake would keep an idle
            // tunnel rekeying forever.
            if (age >= REKEY_AFTER_TIME && (hasSentData || hasSentWhenDueForRekey)) {
                return true
            }
            return age >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT && hasReceivedData
        }

    val expectedPackets: Long get() = window.next
    val receivedPackets: Long get() = window.received

    /**
     * A transport message behind [prefixLength] free bytes. The session must be
     * usable. No packet at all makes a keepalive.
     */
    fun encrypt(packet: ByteArray, offset: Int, length: Int, header: Int, prefixLength: Int): ByteArray {
        val counter = sendCounter++
        val datagram = ByteArray(prefixLength + TRANSPORT_OVERHEAD + length)
        datagram.writeInt(prefixLength, header)
        datagram.writeInt(prefixLength + 4, peerIndex)
        datagram.writeLong(prefixLength + 8, counter)
        sendCipher.seal(counter, packet, offset, length, datagram, prefixLength + TRANSPORT_HEADER_SIZE)

        hasSentData = hasSentData || length > 0
        hasSentWhenDueForRekey = hasSentWhenDueForRekey || age >= REKEY_AFTER_TIME
        return datagram
    }

    /** null if the message is a replay, is not authentic or came too late. */
    fun decrypt(datagram: ByteArray, offset: Int, length: Int): ByteArray? {
        val counter = datagram.readLong(offset + 8)
        // Above 2^63, the counter is negative here.
        if (counter < 0 || counter >= REJECT_AFTER_MESSAGES || age >= REJECT_AFTER_TIME) {
            return null
        }
        // Checked first because it is much cheaper than decrypting.
        if (!window.accepts(counter)) {
            return null
        }
        val packet = receiveCipher.open(
            counter, datagram, offset + TRANSPORT_HEADER_SIZE, length - TRANSPORT_HEADER_SIZE,
        ) ?: return null
        window.insert(counter)
        hasReceivedData = hasReceivedData || packet.isNotEmpty()
        return packet
    }
}
