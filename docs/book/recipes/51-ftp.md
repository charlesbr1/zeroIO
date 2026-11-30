## Recipe : FTP (`zero-ftp`)

> **Design preview.** The proposed FTP companion would cover FTP, explicit TLS, passive mode, and EPSV for IPv6.

Yes, FTP still exists. Mostly because it's wired into a generation of
internal-IT scripts, embedded device firmware, and printer / scanner
drop-folders. `zero-ftp` is the modest layer that lets you talk to it
without dragging in a heavy library.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="server" class="active">Server</button>
  <button data-view="client">Client (async)</button>
</div>

<div class="recipe-pane" data-view="server">

`zero-ftp` ships a server :

```rust
use zero_ftp::server::{FtpServer, AuthOutcome};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    FtpServer::builder()
        .listen("0.0.0.0:21")
        .listen_tls("0.0.0.0:990", cert, key)            // implicit FTPS
        .require_tls(true)
        .auth(|user, pass| async move {
            AuthOutcome::Accept("/srv/ftp/users/{user}".into())
        })
        .root_dir("/srv/ftp")
        .read_only(false)
        .run().await
}
```

Active and passive modes both supported. EPSV / EPRT for IPv6.
`splice` for large file transfers — files served at NIC line rate
without ever touching userspace memory beyond the control channel
grammar.

For a production-grade FTP server, you'd typically use vsftpd /
proftpd — but `zero-ftp::server` is fine for embedded contexts (a
device firmware that exposes a config drop-folder), CI artifact
servers, or replacing a legacy FTPlib-based Python script with
something safer.

</div>

<div class="recipe-pane" data-view="client" hidden>

```rust
use zero_ftp::{Ftp, AuthMode};

#[tokio::main]
async fn main() -> Result<(), zero_ftp::FtpError> {
    let mut ftp = Ftp::connect("ftp.example.com:21").await?;
    ftp.auth_tls().await?;        // upgrade to FTPS via AUTH TLS
    ftp.login("anonymous", "guest@example.com").await?;
    ftp.cwd("/pub/dist").await?;

    let bytes = ftp.retr("README.txt").await?;
    println!("got {} bytes", bytes.len());

    ftp.binary().await?;
    ftp.stor("upload.bin", &my_data).await?;

    let entries = ftp.list_machine_readable().await?;   // MLSD
    for e in entries { println!("{} {} {}", e.name, e.size, e.modify); }

    ftp.quit().await?;
    Ok(())
}
```

`MLSD` (RFC 3659 machine-listing) is preferred over `LIST` —
machine-parseable, no locale-specific timestamp formats.

Passive mode is automatic ; EPSV (RFC 2428, IPv6) is preferred when
both ends speak it. For large transfers, zero-ftp uses zero-io's TCP
shard with `splice(2)` from the data-channel socket directly to a
`std::fs::File` — line-rate throughput on Linux Tier 1.

</div>
</div>

### When FTP at all

- **Legacy interop** : the only honest reason. SCP / SFTP / HTTPS /
  S3 / object storage are all better in 2026.
- **Embedded device firmware** that has FTP and isn't going to grow
  HTTPS.
- **Printer drop-folders** with FTP-only firmware.

If you're building something new, use HTTPS or SFTP. `zero-ftp` is
here so you don't have to maintain a corner of legacy code on a
heavier stack.

### What's NOT in `zero-ftp`

- **SFTP** (SSH-based) — use `russh-sftp` or similar SSH stack.
  SFTP is a different wire protocol entirely (it rides on top of an
  SSH channel).
- **FTPS implicit ("FTPS" without "AUTH TLS")** — supported via
  `listen_tls(...)` on port 990, but explicit AUTH TLS over plain
  FTP (port 21) is the default in `Ftp::connect()` because it's
  what most servers are configured for.
- **Anonymous-only public mirror server** — feasible but not the
  ergonomic target. Use `vsftpd` for that.
