// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

/**
 * A template for a datagram that is sent before a handshake (`i1` to `i5`).
 *
 * See [Obfuscation] for the tags. Text between tags is ignored, as in amneziawg-go.
 * The tags of AmneziaWG 2.0, which put the real message inside the template, are an
 * error: a peer could not read the result.
 *
 * @throws IllegalArgumentException if there are no tags or a tag is not valid
 */
internal class Template(spec: String) {
    private class Element(val length: Int, val write: (datagram: ByteArray, offset: Int) -> Unit)

    private val elements = ArrayList<Element>()

    /** The same for every datagram of this template. */
    val length: Int

    init {
        var total = 0
        var start = spec.indexOf('<')
        while (start >= 0) {
            val end = spec.indexOf('>', start)
            require(end >= 0) { "a tag is not closed" }
            val element = parse(spec.substring(start + 1, end))
            total += element.length
            require(total <= MAX_DATAGRAM_SIZE) { "the datagram would be too long" }
            elements.add(element)
            start = spec.indexOf('<', end)
        }
        require(elements.isNotEmpty()) { "there are no tags" }
        length = total
    }

    /** A datagram with new random bytes and the current time. */
    fun makeDatagram(): ByteArray {
        val datagram = ByteArray(length)
        var offset = 0
        for (element in elements) {
            element.write(datagram, offset)
            offset += element.length
        }
        return datagram
    }

    private fun parse(body: String): Element {
        val words = body.split(' ', '\t', '\r', '\n').filter { it.isNotEmpty() }
        val tag = words.firstOrNull()?.lowercase() ?: ""
        val argument = words.getOrNull(1) ?: ""
        return when (tag) {
            "b" -> {
                val bytes = parseHex(argument)
                Element(bytes.size) { datagram, offset -> bytes.copyInto(datagram, offset) }
            }
            "t" -> Element(4) { datagram, offset ->
                datagram.writeInt(offset, Integer.reverseBytes((System.currentTimeMillis() / 1000).toInt()))
            }
            "r" -> {
                val length = parseLength(tag, argument)
                Element(length) { datagram, offset -> Crypto.randomBytes(length).copyInto(datagram, offset) }
            }
            "rd" -> randomCharacters(parseLength(tag, argument), DIGITS)
            "rc" -> randomCharacters(parseLength(tag, argument), LETTERS)
            "d", "ds", "dz" ->
                throw IllegalArgumentException("<$tag> is from AmneziaWG 2.0, which is not supported")
            else -> throw IllegalArgumentException("<$tag> is not a known tag")
        }
    }

    private fun randomCharacters(length: Int, alphabet: String) = Element(length) { datagram, offset ->
        for (i in offset until offset + length) {
            datagram[i] = alphabet.random(Crypto.random).code.toByte()
        }
    }

    private fun parseLength(tag: String, text: String): Int {
        val length = if (text.all { it in '0'..'9' }) text.toIntOrNull() else null
        require(length != null && length in 1..MAX_DATAGRAM_SIZE) {
            "<$tag> needs a length from 1 to $MAX_DATAGRAM_SIZE"
        }
        return length
    }

    private fun parseHex(text: String): ByteArray {
        val digits = if (text.startsWith("0x", ignoreCase = true)) text.substring(2) else text
        val isValid = digits.isNotEmpty() && digits.length % 2 == 0 &&
            digits.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        require(isValid) { "<b> needs an even number of hex digits" }
        return ByteArray(digits.length / 2) { digits.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    private companion object {
        const val DIGITS = "0123456789"
        const val LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    }
}
