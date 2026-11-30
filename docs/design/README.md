# ZeroIO design

These proposals describe the planned ZeroIO API, configuration system, and protocol support. The examples illustrate design intent. The [project README](../../README.md) describes the current implementation.

| Document | Scope |
| --- | --- |
| [Technical overview](ZERO-IO-SUMMARY.md) | Goals, shard model, and proposed API layers |
| [Public API proposal](PLAN-STEP173-ZERO-IO-RENAME-API.md) | `Io`, events, buffers, and multi-shard routing |
| [Configuration proposal](PLAN-STEP173b-ZERO-IO-CONFIG.md) | Configuration types, validation, and diagnostics |
| [Stream sockets and TLS upgrades](stream-and-tls.md) · [Français](stream-and-tls.fr.md) | TCP and Unix-domain sockets, shared stream events, and TLS on an open TCP connection |
| [April 13 design amendments](2026-04-13-zero-io-plan-amendments-design.md) | Original decisions on TCP events, buffer ownership, and the async bridge |
| [Documentation plan](PLAN-STEP178-ZERO-IO-DOCS.md) | Guides, examples, and coverage planned for the stable API |

The [protocol and backend reference](../book/reference/network-scope.md) indexes the protocol designs and planned platform backends. The [documentation book](../book/SUMMARY.md) provides a guided overview.
