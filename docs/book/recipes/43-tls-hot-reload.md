## Recipe : TLS cert hot-reload

> **Design preview.** This example proposes certificate rotation with kTLS on Linux. The macOS and Windows designs use graceful close and reaccept.

Rotate TLS certificates without dropping in-flight connections.
Operationally critical when your CA shortens cert lifetimes (Let's
Encrypt = 90 days, ACME-shortlived = 6 hours) or when you're rolling out
an emergency revocation.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="watcher">File watcher (async)</button>
</div>

<div class="recipe-pane" data-view="native">

Native control — your application explicitly triggers reload at the
right moment (e.g., from a SIGHUP handler or an ops-API call).

```rust
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zero_io::{Io, Config};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let endpoint = io.http_listen_with(
        zero_io::HttpListenConfig::with_tls(
            "0.0.0.0:443".parse().unwrap(),
            &std::fs::read("cert.pem")?,
            &std::fs::read("key.pem")?,
        )
    )?;

    // Trigger reload on SIGHUP
    let reload = Arc::new(AtomicBool::new(false));
    let r = reload.clone();
    ctrlc::set_handler(move || r.store(true, Ordering::Release))?;

    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(_ev) = io.next_event() { /* handle */ }

        if reload.swap(false, Ordering::AcqRel) {
            let new_cert = std::fs::read("cert.pem")?;
            let new_key = std::fs::read("key.pem")?;
            io.cert_hot_reload(endpoint, &new_cert, &new_key)?;
            println!("cert reloaded");
        }
    }
}
```

`cert_hot_reload` does the atomic swap of the listener's `rustls`
config. Connections that completed handshake with the old cert keep
their session ; new connections (and resumed sessions via tickets
issued post-reload) use the new cert.

</div>

<div class="recipe-pane" data-view="watcher" hidden>

Watch a directory ; when `cert.pem` or `key.pem` changes, atomically
swap the in-memory cert/key. New connections use the new cert ;
in-flight connections finish with the old one.

```rust
use zero_io_async::tls;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tls::watch_and_reload("/etc/zeroio/certs", |new_cert, new_key| async move {
        zero_io_async::http::reload_tls(&new_cert, &new_key).await
    }).await
}
```

The watcher uses `inotify` on Linux (`fanotify` if `CAP_SYS_ADMIN`),
debounces multi-write atomic-rename patterns (`mv -f tmp cert.pem`),
verifies the new cert parses and matches the key before swapping.
On error, keeps the old cert active.

</div>
</div>

### What's swapped, what's not

- **Swapped** : leaf cert + intermediate chain + private key. Used for
  every new TLS handshake (full or 0-RTT) after the swap.
- **NOT swapped** : in-flight TLS handshakes (they complete with the cert
  they started with), session tickets issued before the swap (they remain
  valid for their original lifetime, which is why you set short ticket
  lifetimes — typically 1h — on rotating certs).

### kTLS interaction

With the `linux-ktls` Cargo feature, after handshake the encryption
offloads to the kernel. `cert_hot_reload` updates the userspace `rustls`
config that's used for the handshake ; the kernel's per-socket session
keys are unaffected. Long-lived connections continue with their
established session keys until they negotiate new ones (usually via
KeyUpdate frame, which kTLS handles transparently up to a count limit
configurable in TlsServerConfig).

### Operational reload triggers

- **SIGHUP** — the example above. Convention for "config reload".
- **Ops API** — the design proposes a `cert-reload` command over a Unix domain socket with audit logging.
- **File watcher** — `inotify` on the cert directory. Atomic-rename
  detection : ignore single `WRITE` events, react only to `MOVED_TO` (the
  pattern certbot / cert-manager emit).

### Error handling

If the new cert fails to parse, or the key doesn't match the cert,
`cert_hot_reload` returns `Err(IoError::Tls)` and keeps the old cert
active. Log + alert ; never panic on a cert reload failure.
