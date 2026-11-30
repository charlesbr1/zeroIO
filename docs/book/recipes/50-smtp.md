## Recipe : SMTP (`zero-smtp`)

> **Design preview.** The proposed SMTP companion would cover submission, authentication, STARTTLS, DKIM signing, and pipelining.

The boring-but-essential mail submission. `zero-smtp` is a thin layer
over zero-io's TCP shard that handles the SMTP RFC 5321 grammar
(plus 5322 message format, 6376 DKIM, 4954 AUTH, 3207 STARTTLS).
Replaces `lettre` for `zero-io`-shaped applications.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="server-native" class="active">Server (native)</button>
  <button data-view="server-async">Server (async)</button>
  <button data-view="client-native">Client (native)</button>
  <button data-view="client-async">Client (async, lettre-shaped)</button>
</div>

<div class="recipe-pane" data-view="server-native">

A minimal MTA folded into a zero-io shard — accept connections, drive
the SMTP grammar yourself, surface received messages as events :

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};
use zero_io::smtp::{SmtpListener, SmtpAuth};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    io.smtp_listen("0.0.0.0:25".parse().unwrap())?;
    io.smtp_listen_tls("0.0.0.0:465".parse().unwrap(), &cert, &key)?;

    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::SmtpAuth { conn, user, pass, request_id } => {
                    if user == "alice" && pass == "secret" {
                        io.smtp_auth_accept(request_id)?;
                    } else {
                        io.smtp_auth_reject(request_id)?;
                    }
                }
                Event::SmtpMessage { from, to, body, .. } => {
                    println!("from={from} to={to:?} {} bytes", body.len());
                    // store / relay / bounce
                }
                _ => {}
            }
        }
    }
}
```

The shard owns the listener, runs EHLO / STARTTLS / AUTH / MAIL FROM /
RCPT TO / DATA per-connection, and surfaces complete messages as
`Event::SmtpMessage`. Auth is delegated back to your code via
`Event::SmtpAuth` — accept or reject by request id.

</div>

<div class="recipe-pane" data-view="server-async" hidden>

`zero-smtp::server::SmtpServer` — async builder, callbacks, hot-reload
TLS via [TLS hot-reload](43-tls-hot-reload.md) :

```rust
use zero_smtp::server::{SmtpServer, AuthOutcome};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    SmtpServer::builder()
        .listen("0.0.0.0:25")
        .listen_tls("0.0.0.0:465", cert, key)
        .auth(|user, pass| async move {
            AuthOutcome::Accept
        })
        .on_message(|msg| async move {
            println!("got message: {} bytes", msg.body().len());
            Ok(())
        })
        .run().await
}
```

Submission port (587) and SMTPS (465) supported ; STARTTLS on 25 if
you need it. The server handles the wire grammar ; you focus on auth
+ storage. Useful for transactional bounce processing or an embedded
relay — not a full Postfix replacement.

</div>

<div class="recipe-pane" data-view="client-native" hidden>

If you want SMTP without the `zero-smtp` ergonomics — for a custom
relay or a forwarder that mutates messages mid-flight — drop to
native zero-io TCP and drive the SMTP grammar yourself.

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event, MessageKind};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let conn = io.tcp_connect("smtp.example.com:587".parse().unwrap())?;

    let mut state = SmtpState::Greeting;
    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::Connected { conn, .. } => { /* wait for 220 banner */ }
                Event::StreamFrame { conn, kind: MessageKind::Data, data, .. } => {
                    state = state.advance(&data, &mut io, conn)?;
                    if state == SmtpState::Done { return Ok(()); }
                }
                _ => {}
            }
        }
    }
}
```

You'd hand-implement the EHLO / STARTTLS / AUTH / MAIL FROM / RCPT
TO / DATA state machine. ~300 lines for a complete client. Use the
`zero-smtp` crate (next tab) for everything except genuinely custom
flows.

</div>

<div class="recipe-pane" data-view="client-async" hidden>

```rust
use zero_smtp::{SmtpTransport, Mailbox, Message, Credentials};

#[tokio::main]
async fn main() -> Result<(), zero_smtp::SmtpError> {
    let mailer = SmtpTransport::relay("smtp.example.com")?
        .credentials(Credentials::new("user", "pass"))
        .starttls(true)
        .build();

    let msg = Message::builder()
        .from(Mailbox::parse("alice@example.com")?)
        .to(Mailbox::parse("bob@example.com")?)
        .subject("Hello from zero-smtp")
        .body("Plain text body or MIME multipart.")?;

    mailer.send(msg).await?;
    Ok(())
}
```

The `SmtpTransport` builder is API-shaped after `lettre` — same
method names, same authentication knobs. Drop-in for code that's
currently using lettre.

DKIM signing :

```rust
let signer = zero_smtp::DkimSigner::ed25519_pem(&key_pem)?
    .with_selector("zero")
    .with_domain("example.com");
let mailer = SmtpTransport::relay(...).dkim(signer).build();
```

Ed25519 signing is O(80 µs per message) vs RSA-2048 ~6 ms. Use
Ed25519 for high-volume relays.

</div>
</div>

### When zero-smtp, when something else

- **`zero-smtp`** : you're sending transactional mail (alerts,
  signups, password resets), embedding a relay, or replacing
  `lettre` in an existing app.
- **External MTA** (Postfix, Exim) : you have heavy mail volume,
  queue persistence with millions of pending messages, or compliance
  policy requires a battle-tested MTA.
- **Mailgun / SendGrid / SES** : you don't want to run mail at all.
  Use their HTTPS API via the [HTTP client](34-http-client.md) recipe.

### Pitfalls

- **Sender reputation** : direct send from a fresh IP usually lands
  in spam. For non-relay use, route through an established relay
  (Postfix on a warmed IP, or a transactional service).
- **DKIM + SPF + DMARC** : DKIM signing alone isn't enough — your
  sending domain needs aligned SPF, and a published DMARC record.
  `zero-smtp` signs ; the rest is DNS configuration.
- **STARTTLS opportunistic** : RFC 3207 STARTTLS is opportunistic
  by default ; downgrade attacks are real on port 25. Enforce
  STARTTLS for submission (587), require TLS for SMTPS (465).
