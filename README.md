# ZeroIO

ZeroIO is a Rust networking library for explicit buffer ownership and shard-based I/O. It provides reusable packet buffers, a shard runtime, UDP over Linux `io_uring`, and low-level server components for QUIC and WebTransport.

## Platform and protocol coverage

Linux is the supported platform. The roadmap covers native backends for macOS and Windows, the high-level `Io` interface, client transports, and additional protocols including TCP, HTTP, and WebSocket.

## Get started

Build on Linux with stable Rust and Cargo, a C/C++ toolchain, Clang, CMake, and libelf development headers (`libelf-dev` on Ubuntu). The Linux backend tests require access to `io_uring`.

```sh
cargo +stable build --locked
cargo +stable test --locked --lib -- --test-threads=1
cargo +stable doc --locked --no-deps --open
```

## Documentation

- Architecture, buffer ownership, and runtime concepts in the [documentation book](docs/book/SUMMARY.md).
- API and configuration specifications in the [design documents](docs/design/README.md).
- Implementation status and protocol plans in the [roadmap](docs/book/reference/20-roadmap.md).
- API design overview on the [ZeroIO website](https://0io.xmit.dev/).

## License

ZeroIO is available under the [MIT License](LICENSE). Vendored dependencies include their own license notices.
