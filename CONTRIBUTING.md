# Contributing

Bug reports and pull requests are welcome. Report vulnerabilities in private, as [SECURITY.md](SECURITY.md) describes.

## Scope

Culvert implements the protocol for one peer and does no I/O. Sockets, TUN devices, routing and configuration files belong in the app that uses it. For anything larger than a fix, open an issue first.

[Culvert for Apple platforms](https://github.com/ChuteDevs/culvert) has the same protocol logic. If you find a mistake in the handshake, the sessions or the timers, it is probably in both.

## Before you open a pull request

1. Add a test for the behavior that you change. Tests that depend on time extend `ClockTest` and call `advance`. They do not sleep.
2. Run the tests:

   ```sh
   ./gradlew test
   ```

3. If you changed the handshake, the sessions or the timers, also run `interop/run.sh`. It needs cargo.
4. If you changed the public API, update its documentation and the example in `README.md`.

The library must keep working with Java 8 and Android 5 (API level 21). The build checks Java 8. For Android, look up when a class or function was added: many parts of Java 8 came later, such as `java.time` and `java.util.Base64`.

Use four spaces for indentation and keep lines within 120 columns. Do not put real keys or server addresses in tests, issues or pull requests.

## License

By contributing, you agree to license your work under the [BSD 3-Clause License](LICENSE). If you adapt code from another project, keep its notice and add it to [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
