// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package life.chute.culvert

/** Remembers which of the last 1024 message counters have arrived. */
internal class ReplayWindow {
    // The bitmap is a ring: counter n is at bit n % 1024. Moving forward only has
    // to clear the bits that come into use again.
    private val seen = LongArray(SIZE / 64)

    /** One more than the highest counter that has arrived. */
    var next = 0L
        private set
    var received = 0L
        private set

    /** Whether [counter] is new and not too old. */
    fun accepts(counter: Long): Boolean {
        if (counter >= next) {
            return true
        }
        return next - counter <= SIZE && seen[word(counter)] and bit(counter) == 0L
    }

    /** Only call this for an authentic message that [accepts] has accepted. */
    fun insert(counter: Long) {
        if (counter >= next) {
            if (counter - next >= SIZE) {
                seen.fill(0)
            } else {
                for (skipped in next until counter) {
                    seen[word(skipped)] = seen[word(skipped)] and bit(skipped).inv()
                }
            }
            next = counter + 1
        }
        seen[word(counter)] = seen[word(counter)] or bit(counter)
        received++
    }

    private fun word(counter: Long) = (counter % SIZE / 64).toInt()

    private fun bit(counter: Long) = 1L shl (counter % 64).toInt()

    private companion object {
        const val SIZE = 1024
    }
}
