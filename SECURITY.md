# Security policy

Please do not report a vulnerability in a public issue. Use [**Report a vulnerability**](https://github.com/ChuteDevs/culvert-kotlin/security/advisories/new) to open a private report, or write to [support@chute.life](mailto:support@chute.life).

Include the version or commit, what an attacker can do, and the steps or a test that shows it. Use keys that you made for the report, never real ones.

## What counts

- Accepting data that is forged or replayed, or that comes from another peer.
- An exception that a datagram causes.
- Using a nonce twice, for example when several threads use a tunnel.
- Leaking keys or packet contents, for example in the message of an exception.
- A way for someone without the keys to stop a tunnel from working, if the app passes the address of each sender to `read`.

Culvert has not had an independent security audit.

## What the app has to do

These are not vulnerabilities in Culvert, but they matter to every app that uses it:

- Check the source address of each packet that comes out of a tunnel. Culvert does not know which addresses the peer may use.
- Store private keys safely, for example encrypted with a key from the Android Keystore.
- Expect keys to stay in memory for a while after a tunnel is no longer used. Kotlin cannot reliably erase them.
