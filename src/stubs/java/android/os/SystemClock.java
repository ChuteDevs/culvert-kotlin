// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package android.os;

/** Only to compile against. This class is not part of the library. */
public final class SystemClock {
    private SystemClock() {}

    public static native long elapsedRealtimeNanos();
}
