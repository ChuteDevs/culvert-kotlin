// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

import android.os.SystemClock

/** Seconds from any starting point. */
internal object Clock {
    private val isAndroid = System.getProperty("java.vm.name") == "Dalvik"

    @Volatile
    var testClock: (() -> Double)? = null

    fun now(): Double {
        testClock?.let { return it() }
        // On Android, nanoTime() stops while the device sleeps. A tunnel would then
        // go on with a session that the peer has already dropped.
        return (if (isAndroid) AndroidClock.nanoseconds() else System.nanoTime()) / 1e9
    }
}

/** Separate, so that other systems never load a class that needs Android. */
private object AndroidClock {
    fun nanoseconds(): Long = SystemClock.elapsedRealtimeNanos()
}
