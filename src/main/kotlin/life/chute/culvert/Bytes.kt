// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

internal fun ByteArray.readInt(offset: Int): Int =
    (this[offset].toInt() and 0xff) or
        (this[offset + 1].toInt() and 0xff shl 8) or
        (this[offset + 2].toInt() and 0xff shl 16) or
        (this[offset + 3].toInt() and 0xff shl 24)

internal fun ByteArray.readLong(offset: Int): Long =
    (readInt(offset).toLong() and 0xffffffffL) or (readInt(offset + 4).toLong() shl 32)

internal fun ByteArray.writeInt(offset: Int, value: Int) {
    this[offset] = value.toByte()
    this[offset + 1] = (value ushr 8).toByte()
    this[offset + 2] = (value ushr 16).toByte()
    this[offset + 3] = (value ushr 24).toByte()
}

internal fun ByteArray.writeLong(offset: Int, value: Long) {
    writeInt(offset, value.toInt())
    writeInt(offset + 4, (value ushr 32).toInt())
}

/** A 16-bit number in network byte order. */
internal fun ByteArray.readBigEndianShort(offset: Int): Int =
    (this[offset].toInt() and 0xff shl 8) or (this[offset + 1].toInt() and 0xff)

internal fun requireRange(array: ByteArray, offset: Int, length: Int) {
    require(offset >= 0 && length >= 0 && length <= array.size - offset) {
        "offset $offset and length $length do not fit into ${array.size} bytes"
    }
}
