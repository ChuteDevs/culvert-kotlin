# Culvert for Kotlin

The WireGuard protocol for Android and the JVM, written in Kotlin. No native code, so there is nothing to build for each processor.

Culvert handles one peer: the handshake, encryption, rekeying, keepalives and timers. It does no I/O. You give it IP packets and UDP datagrams, and it gives you back datagrams to send and IP packets to deliver. That makes it fit into a `VpnService`, a server, an app with its own network stack, or a test.

This is the Kotlin version of [Culvert](https://github.com/ChuteDevs/culvert) for Apple platforms. Both began as a port of Cloudflare's [boringtun](https://github.com/cloudflare/boringtun) and are tested against it.

- Works from Kotlin and Java, on Java 8 or later and on Android 5 or later
- Can be used from any thread
- Preshared keys, persistent keepalive, cookies under load, roaming
- Optional [AmneziaWG](https://docs.amnezia.org/documentation/amnezia-wg/) 1.0 and 1.5 parameters
- One dependency besides the Kotlin standard library: [Bouncy Castle](https://www.bouncycastle.org)

> [!NOTE]
> Culvert has not had an independent security audit.

## Install

In your `build.gradle.kts`:

```kotlin
repositories {
    mavenCentral()
}

dependencies {
    implementation("life.chute:culvert:0.1.1")
}
```

You can also build it yourself, for example when a version is not on Maven Central yet. You need JDK 11 to 24. Run `./gradlew publishToMavenLocal` in a copy of this repository, and add `mavenLocal()` to the `repositories` of your project.

## Use

This is a complete peer. `send` puts a datagram on your UDP socket, and `deliver` passes a packet to your TUN device.

```kotlin
import life.chute.culvert.Tunnel
import java.net.InetSocketAddress

class Peer(
    privateKey: ByteArray,
    peerPublicKey: ByteArray,
    @Volatile private var endpoint: InetSocketAddress,
    private val send: (ByteArray, InetSocketAddress) -> Unit,
    private val deliver: (ByteArray) -> Unit,
) {
    private val tunnel = Tunnel(privateKey, peerPublicKey, persistentKeepalive = 25)

    /** A packet from the TUN device. */
    fun write(packet: ByteArray) {
        tunnel.write(packet).forEach { send(it, endpoint) }
    }

    /** A datagram from the UDP socket. */
    fun read(datagram: ByteArray, sender: InetSocketAddress) {
        val result = tunnel.read(sender.address, datagram)
        if (result.isAuthentic) {
            endpoint = sender // The peer may have moved.
        }
        result.cookieReply?.let { send(it, sender) } // Not to the peer.
        result.datagrams.forEach { send(it, endpoint) }
        // Check here that the source address is one that the peer may use.
        result.packet?.let(deliver)
    }

    /** Call this about every 250 ms. */
    fun tick() {
        tunnel.tick().datagrams.forEach { send(it, endpoint) }
    }
}
```

Keys are 32 raw bytes. Configuration files have them in Base64. `Keys.generatePrivateKey()` and `Keys.publicKey(privateKey)` make new ones.

Keep these in mind:

- **Allowed IPs are up to you.** Culvert does not know them. Check the source address of every packet that it delivers.
- **Order.** Send the datagrams of one result in the order of the list. With several threads, packets can overtake each other. WireGuard allows that, but TCP inside the tunnel gets slower.
- **Roaming.** Take a new address for the peer only from a datagram for which `isAuthentic` is true. After a network change on your side, `forceHandshake()` makes the peer learn your new address right away.
- **Load.** Pass the sender's IP address to `read`. Without it, forged handshake messages can keep real ones from getting through.
- **Several peers on one socket.** Give each tunnel its own `index`. The documentation of `read` describes how to find the tunnel for a datagram.
- **Keys in memory.** Kotlin cannot reliably erase memory. Keys stay there until the garbage collector reuses it.
- **Sleep.** On Android, Culvert uses a clock that goes on while the device sleeps. On a desktop JVM, it depends on the system whether it does. After a long sleep, call `forceHandshake()`.

### AmneziaWG

Pass an `Obfuscation` to the tunnel. The parameters have the names from the configuration file:

```kotlin
val obfuscation = Obfuscation.Builder().apply {
    jc = 4
    jmin = 40
    jmax = 70
    s1 = 15
    s2 = 32
    h1 = "1234567"
    h2 = "7654321"
    h3 = "3456789"
    h4 = "9876543"
}.build()
val tunnel = Tunnel(privateKey, peerPublicKey, obfuscation = obfuscation)
```

With `jc` or `i1` to `i5`, extra datagrams go out before each handshake initiation. They are part of the lists that the functions return.

The data tags of AmneziaWG 2.0 (`<d>`, `<ds>`, `<dz>`) are not supported.

## Differences from boringtun

- After giving up on a peer that does not answer, a tunnel with a keepalive interval keeps trying.
- Giving up does not end the sessions. Until they are 180 seconds old, they still accept what the peer sends, as in WireGuard itself.
- A tunnel normally starts a handshake on its own only when its last handshake message is at least 5 seconds old, as in wireguard-go.
- A tunnel stops repeating its initiation once the peer has answered an earlier one. Otherwise it could never connect to WireGuard for Linux when a round trip takes much more than 5 seconds.
- The 10-second keepalive and the 15-second handshake retry count from the packet that needs an answer.
- One sender gets at most 20 handshake messages per second, even with a valid cookie.
- There is no device or UAPI layer.

Like boringtun, Culvert does not pad packets, so an observer can see their exact length.

## Test

```sh
./gradlew test
interop/run.sh              # connects to boringtun; needs cargo
```

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for vulnerabilities.

## License

[BSD 3-Clause](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the work that Culvert builds on.

WireGuard is a registered trademark of Jason A. Donenfeld. Culvert is not affiliated with or endorsed by the WireGuard project, Cloudflare or Amnezia.
