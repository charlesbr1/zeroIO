# Stream sockets and TLS upgrades

**English** · [Français](stream-and-tls.fr.md)

This proposal describes how TCP, Unix-domain sockets, and TLS upgrades fit into the planned `Io` interface. It uses the same buffer ownership and event model across the stream transports.

## TCP and Unix-domain sockets

TCP listeners and clients would provide reliable byte streams over IP. Unix-domain stream sockets would reuse the stream handler for local IPC, such as database connections and services on the same host. The listener would accept a filesystem path and expose configuration for the backlog and write buffers.

| Operation | Proposed interface |
| --- | --- |
| Listen on TCP or connect to a TCP peer | `tcp_listen`, `tcp_connect` |
| Listen on a Unix-domain path | `uds_listen`, `uds_listen_with` |
| Connect to a local Unix-domain path | `uds_connect` |
| Receive stream bytes | `Event::StreamFrame` |

The handler would publish received bytes as borrowed events. Applications assemble their own message boundaries from the stream. Write buffers would handle partial sends and backpressure. Connection events would preserve the protocol identity, and each half of a stream could close independently. Socket options remain specific to the underlying transport.

Path validation, permissions, and the handling of existing filesystem entries belong to the Unix-domain listener setup. The proposed tests cover loopback, concurrent connections, invalid paths, and rebinding. Backend support would be confirmed per operating system. [TCP echo design](../book/recipes/36b-tcp-echo.md) · [Proposed `Io` API](PLAN-STEP173-ZERO-IO-RENAME-API.md)

## TLS on an open TCP connection

Some application protocols negotiate an upgrade after opening a cleartext connection. SMTP uses STARTTLS, and explicit FTPS uses `AUTH TLS` on the control connection. The proposed client operation `tls_upgrade` and server operation `tls_accept_upgrade` start the handshake on that same TCP connection after the application negotiates the upgrade.

1. The application exchanges the cleartext upgrade command and response, then hands control of the stream to the TLS handshake.
2. The transport performs the handshake with its configured credentials and verification policy and enforces a configurable timeout.
3. After a successful handshake, reads deliver decrypted bytes to the application and writes pass through the selected TLS backend.

The portable design uses `rustls` for TLS record processing in userspace. Linux can optionally hand off established keys to kTLS when kernel capabilities and the negotiated parameters allow it. If that handoff is unavailable, the stream continues through `rustls`. Direct TLS at connection establishment and certificate reloading have separate designs.

Validation covers invalid certificates, handshake timeouts, repeated upgrade requests, fragmented TLS records, and equivalent stream behavior across the userspace and optional kernel paths. [SMTP](../book/recipes/50-smtp.md) · [FTP and FTPS](../book/recipes/51-ftp.md) · [Certificate reload](../book/recipes/43-tls-hot-reload.md)

[Protocol and backend reference](../book/reference/network-scope.md) · [Design index](README.md)
