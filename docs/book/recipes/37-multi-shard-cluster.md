## Recipe : multi-shard cluster

> **Design preview.** This example uses the proposed `IoCluster` facade and multi-shard routing APIs.

A 4-shard QUIC server with CPU pinning, NUMA awareness, and graceful
shutdown. The full pattern for production multi-shard.

```rust
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zero_io::{IoCluster, ClusterConfig, RoutingStrategy, ExpectedProtocols, Event};

fn main() -> std::io::Result<()> {
    let cert = std::fs::read("cert.pem")?;
    let key = std::fs::read("key.pem")?;

    let cluster = IoCluster::new(ClusterConfig {
        shard_count: 4,
        routing: RoutingStrategy::ReusePortCbpf,
        cpu_affinity: true,                    // pin shards to cores 0..N
        expected_protocols: ExpectedProtocols::default().with_quic(),
        ..Default::default()
    })?;
    cluster.quic_listen("0.0.0.0:4433".parse().unwrap(), &cert, &key)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    {
        let s = shutdown.clone();
        ctrlc::set_handler(move || s.store(true, Ordering::Release))?;
    }

    let handles: Vec<_> = cluster.into_shards().enumerate()
        .map(|(idx, mut shard)| {
            let stop = shutdown.clone();
            std::thread::Builder::new()
                .name(format!("zero-io-shard-{idx}"))
                .spawn(move || run_shard(idx, &mut shard, stop))
                .unwrap()
        }).collect();
    for h in handles { h.join().unwrap()?; }
    Ok(())
}

fn run_shard(idx: usize, shard: &mut zero_io::ShardIo, stop: Arc<AtomicBool>)
    -> std::io::Result<()>
{
    println!("shard {idx} ready");
    while !stop.load(Ordering::Acquire) {
        shard.poll(Duration::from_millis(50))?;
        while let Some(ev) = shard.next_event() {
            match ev {
                Event::Datagram { conn, data } => {
                    let mut buf = shard.send_buffer(data.len())?;
                    buf.write(data);
                    shard.send_datagram(conn, buf)?;
                }
                _ => {}
            }
        }
    }
    // graceful drain
    println!("shard {idx} draining");
    let conns: Vec<_> = shard.connections().collect();
    for conn in conns {
        let _ = shard.close_graceful(conn, Duration::from_secs(3));
    }
    let drain_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while shard.conn_count() > 0 && std::time::Instant::now() < drain_deadline {
        shard.poll(Duration::from_millis(10))?;
        while let Some(_) = shard.next_event() {}
    }
    println!("shard {idx} stopped ({} conns left)", shard.conn_count());
    Ok(())
}
```

### What's load-bearing

- **`cpu_affinity: true`** — `pthread_setaffinity_np` pins each shard to a
  core. The kernel scheduler doesn't migrate threads between cores. Cache
  hits stay hot.
- **`thread::Builder::new().name(...)`** — named threads show up in
  `top -H` / `perf top` / your APM tooling as `zero-io-shard-N`. Trivially
  helpful in production.
- **The shutdown protocol** — sets `AtomicBool` from signal handler ; each
  shard checks it on its `poll()` loop boundary. Then `close_graceful` per
  conn, drain `poll()` calls until done or deadline, exit thread. No
  abrupt drops.

### NUMA-aware variant

```rust
let cluster = IoCluster::new(ClusterConfig {
    shard_count: 8,                            // 4 cores per NUMA node × 2 nodes
    routing: RoutingStrategy::ReusePortCbpf,
    cpu_affinity: true,
    numa_aware: true,                          // pool memory placed near pinned core
    ..Default::default()
})?;
```

`numa_aware: true` enables first-touch allocation : the shard's pools are
allocated from inside the shard's thread, after pinning, so the kernel
places the pages on the correct NUMA node. Cross-node memory access (slow
on big multi-socket boxes) is avoided.

### Verifying it works

```
$ ./your-server &
$ sudo perf record -g -p $(pidof your-server) -- sleep 5
$ sudo perf report
```

You should see :
- 4 (or N) `zero-io-shard-*` threads each at ~25% CPU under load.
- Userspace time dominant ; softirq time low (kernel network stack stays
  out of the way thanks to io_uring).
- No `__schedule` / context switches if `SQPOLL` is on.

If you see lock contention in `parking_lot`, `tokio`, or anywhere across
shards, that's a bug — the design is lock-free across shards by
construction.

### Sizing

- **`shard_count = num_cpus`** by default. For network-bound workloads,
  this is right. For CPU-bound workloads (heavy compute in the handler),
  you might leave a core for OS work and use `num_cpus - 1`.
- **Power of 2** is required by some BPF routing programs (mask-based
  shard ID). Cluster will reject non-power-of-2 with `IoError::Config(...)`.
- **Cap depends on routing strategy** — see [Single shard vs cluster](../runtime/10-single-vs-cluster.md)
  cap table.

### What you don't need

- **Cross-shard channels** for general data. Connections are sticky to one
  shard. The shard owns its connection state. No coordination needed.
- **Locks** anywhere in your handler. The shard is single-threaded.
- **Tokio runtime** unless you have async work — see
  [Async integration](../runtime/12-async-zeroruntime.md) for the bridge pattern.
