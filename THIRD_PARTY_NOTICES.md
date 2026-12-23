# Third-party notices

## boringtun

Culvert began as a port of [boringtun](https://github.com/cloudflare/boringtun) by Cloudflare. The handshake, sessions, timers and rate limiter follow its design. boringtun is under the BSD 3-Clause License, and its copyright notice is in [LICENSE](LICENSE).

## amneziawg-go

The AmneziaWG parameters in `Obfuscation.kt` and `Template.kt` follow the behavior of [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go), which is under this license:

> Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of
> this software and associated documentation files (the "Software"), to deal in
> the Software without restriction, including without limitation the rights to
> use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
> of the Software, and to permit persons to whom the Software is furnished to do
> so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

## Libraries

Culvert uses [Bouncy Castle](https://www.bouncycastle.org) (MIT License) and the [Kotlin standard library](https://kotlinlang.org) (Apache License 2.0). Neither is part of this repository. The Gradle wrapper in `gradle/wrapper` is part of [Gradle](https://gradle.org) (Apache License 2.0).
