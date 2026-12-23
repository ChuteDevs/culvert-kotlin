// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

/**
 * AmneziaWG 1.0 and 1.5 parameters, made with a [Builder]. Tunnels can share one object.
 */
public class Obfuscation private constructor(builder: Builder) {
    /**
     * A number that is 0 and a text that is null or empty keep the WireGuard default.
     * Both peers must agree on [s1] to [s4] and [h1] to [h4].
     */
    public class Builder {
        /** Number of random datagrams to send before a handshake, up to 65535. */
        public var jc: Int = 0

        /** Smallest size of these datagrams. */
        public var jmin: Int = 0

        /** Largest size of these datagrams, up to 65507. `jc` * `jmax` can be up to 16 MiB. */
        public var jmax: Int = 0

        /**
         * Random bytes in front of an initiation. `s1` + 56 must not be equal to `s2`:
         * both messages would have the same length.
         */
        public var s1: Int = 0

        /** Random bytes in front of a response. */
        public var s2: Int = 0

        /** Random bytes in front of a cookie reply. */
        public var s3: Int = 0

        /**
         * Random bytes in front of a transport message. This makes every datagram longer,
         * so subtract it from the MTU.
         */
        public var s4: Int = 0

        /**
         * Message type that replaces 1: "N" or "start-end", decimal. The four types must
         * not overlap.
         */
        public var h1: String? = null

        /** Message type that replaces 2. */
        public var h2: String? = null

        /** Message type that replaces 3. */
        public var h3: String? = null

        /** Message type that replaces 4. */
        public var h4: String? = null

        /**
         * Template of a datagram to send before a handshake. Tags: `<b 0xHEX>` bytes,
         * `<r N>` random bytes, `<rd N>` random digits, `<rc N>` random letters, `<t>`
         * 32-bit Unix time.
         */
        public var i1: String? = null

        /** Second template. */
        public var i2: String? = null

        /** Third template. */
        public var i3: String? = null

        /** Fourth template. */
        public var i4: String? = null

        /** Fifth template. */
        public var i5: String? = null

        /**
         * @throws IllegalArgumentException if the parameters contradict each other or
         *   cannot work. The message says which one.
         */
        public fun build(): Obfuscation = Obfuscation(this)
    }

    private val junkCount = builder.jc
    // An empty datagram would not hide anything.
    private val junkLengths = maxOf(builder.jmin, 1)..builder.jmax
    private val prefixLengths = with(builder) { intArrayOf(s1, s2, s3, s4) }
    private val headers: List<LongRange>
    private val templates: List<Template>

    init {
        val jmin = builder.jmin
        val jmax = builder.jmax
        require(junkCount in 0..MAX_JUNK_COUNT) { "jc must be from 0 to $MAX_JUNK_COUNT" }
        require(jmin >= 0) { "jmin must not be negative" }
        if (junkCount > 0) {
            require(jmax > 0) { "jmax must be set when jc is set" }
            require(jmax >= jmin) { "jmax must not be smaller than jmin" }
            require(jmax <= MAX_DATAGRAM_SIZE) { "jmax must not be greater than $MAX_DATAGRAM_SIZE" }
            // They are made all at once, before every initiation.
            require(junkCount.toLong() * jmax <= MAX_JUNK_SIZE) { "jc * jmax must not be greater than $MAX_JUNK_SIZE" }
        }

        for (type in MessageType.all) {
            val length = prefixLengths[type.ordinal]
            val limit = MAX_DATAGRAM_SIZE - type.size
            require(length >= 0) { "s${type.number} must not be negative" }
            require(length <= limit) { "s${type.number} must not be greater than $limit" }
        }
        // Otherwise both messages have the same length, which is easy to spot.
        require(builder.s1 + MessageType.INITIATION.size != builder.s2 + MessageType.RESPONSE.size) {
            "s1 + ${MessageType.INITIATION.size} must not be equal to s2 + ${MessageType.RESPONSE.size}"
        }

        headers = with(builder) { listOf(h1, h2, h3, h4) }.mapIndexed { index, text -> parseHeader(index + 1, text) }
        for (i in headers.indices) {
            for (j in i + 1 until headers.size) {
                val overlap = headers[i].first <= headers[j].last && headers[j].first <= headers[i].last
                require(!overlap) { "h${i + 1} and h${j + 1} overlap" }
            }
        }

        templates = with(builder) { listOf(i1, i2, i3, i4, i5) }.mapIndexedNotNull { index, spec ->
            try {
                if (spec.isNullOrBlank()) null else Template(spec)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("i${index + 1}: ${e.message}")
            }
        }
    }

    /** false if all parameters have their defaults, which is plain WireGuard. */
    internal val isEnabled: Boolean
        get() = junkCount > 0 || templates.isNotEmpty() || MessageType.all.any {
            prefixLengths[it.ordinal] > 0 || headers[it.ordinal] != it.number.toLong()..it.number.toLong()
        }

    internal fun prefixLength(type: MessageType): Int = prefixLengths[type.ordinal]

    internal fun header(type: MessageType): Int =
        headers[type.ordinal].let { Crypto.random.nextLong(it.first, it.last + 1) }.toInt()

    internal fun hasHeader(type: MessageType, header: Int): Boolean =
        (header.toLong() and 0xffffffffL) in headers[type.ordinal]

    /** The datagrams to send before an initiation: `i1` to `i5`, then the junk. */
    internal fun makePreludes(): List<ByteArray> =
        templates.map { it.makeDatagram() } +
            List(junkCount) { Crypto.randomBytes(junkLengths.random(Crypto.random)) }

    private fun parseHeader(number: Int, text: String?): LongRange {
        if (text.isNullOrBlank()) {
            return number.toLong()..number.toLong()
        }
        val bounds = text.split('-').map { parseNumber(it.trim()) }
        val first = bounds.first()
        val last = bounds.last()
        require(bounds.size <= 2 && first != null && last != null) {
            "h$number must be a 32-bit number or a range such as 100-200"
        }
        require(first <= last) { "the range of h$number ends before it starts" }
        return first..last
    }

    private fun parseNumber(text: String): Long? =
        if (text.all { it in '0'..'9' }) text.toLongOrNull()?.takeIf { it <= 0xffffffffL } else null

    private companion object {
        const val MAX_JUNK_COUNT = 65535
        const val MAX_JUNK_SIZE = 16 * 1024 * 1024
    }
}

// null in place of an Obfuscation means plain WireGuard.

/** Length of the random prefix (`s1` to `s4`). */
internal fun Obfuscation?.prefixLengthFor(type: MessageType): Int = this?.prefixLength(type) ?: 0

/** The value for the type field of a message (`h1` to `h4`). */
internal fun Obfuscation?.headerFor(type: MessageType): Int = this?.header(type) ?: type.number

/**
 * Whether a datagram has the length and the header of [type]. It can match several types
 * by chance: they have their headers at different places.
 */
internal fun Obfuscation?.matches(type: MessageType, datagram: ByteArray, offset: Int, length: Int): Boolean {
    val prefixLength = prefixLengthFor(type)
    if (!type.matchesLength(length - prefixLength)) {
        return false
    }
    val header = datagram.readInt(offset + prefixLength)
    return this?.hasHeader(type, header) ?: (header == type.number)
}
