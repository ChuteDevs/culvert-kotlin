// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

/** Curve25519 keys as 32 raw bytes. Configuration files have the same bytes in Base64. */
public object Keys {
    @JvmStatic
    public fun generatePrivateKey(): ByteArray = Crypto.generatePrivateKey()

    @JvmStatic
    public fun publicKey(privateKey: ByteArray): ByteArray {
        requireKey("private key", privateKey)
        return Crypto.publicKey(privateKey)
    }
}

internal fun requireKey(name: String, key: ByteArray) {
    require(key.size == KEY_SIZE) { "the $name must have $KEY_SIZE bytes, not ${key.size}" }
}
