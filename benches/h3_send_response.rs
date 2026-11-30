//! Bench de latence des envois HEADERS H3.
//!
//! Compare l'API allouante (`send_response` — `vec![0; headers_len]` par
//! appel) a l'API zero-alloc `send_response_with_buf` (buffer reutilise,
//! aucune allocation apres warmup).
//!
//! Execution : `cargo bench -p charting-transport --bench h3_send_response`
//!
//! Harness `iter_custom` + chunked stream pre-creation (PLAN-STEP172b §172b.3,
//! redesign 2026-04-28 option (a)). La region temporisee couvre uniquement
//! N appels `send_response*` consecutifs sur des streams pre-prepares ;
//! setup session + handshake + send_request + drain server events sont
//! **hors region temporisee**. Chunk de 100 streams par session permet
//! de respecter la limite quiche `initial_max_streams_bidi` sans recreer
//! la session pour chaque iter.
//!
//! La precedente version `iter_batched(setup, routine, SmallInput)` etait
//! setup-dominated : le cout `Session::new + handshake QUIC + send_request`
//! (~280 us / iter) noyait le cout encode + alloc reels (~50-500 ns), donc
//! le harness ne pouvait PAS discriminer le gain zero-alloc. Les chiffres
//! historiques 278.97 us vs 297.48 us (+6.6% plus lent — 172a §4.4 D-fix
//! 2026-04-24) sont obsoletes post-redesign.
//!
//! La garantie zero-alloc reste etablie independamment du bench :
//! - revue de code (absence de `vec!`, `Vec::new`, `Box::new`, `format!`
//!   dans le chemin patche),
//! - suite d'equivalence byte-for-byte + invariants (19 tests dans
//!   `vendor/quiche-0.28.0/src/h3/mod.rs`),
//! - Creusot C1 contract `encode_header_block_into` pure-fn 0 heap alloc
//!   (PLAN-STEP172-IO-OPTIMIZATIONS.md §172.F).

use std::time::{Duration, Instant};

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use quiche::h3::Header;

// Cree une session H3 handshaked (serveur + client) pour les benches.
// `quiche::h3::testing::Session` est accessible grace a la feature `internal`
// declaree dans `[dev-dependencies]` de Cargo.toml — active uniquement pour
// les builds test/bench, pas pour la lib release.
//
// Override des limites quiche default (`initial_max_streams_bidi = 5`,
// `initial_max_data = 1500`) — on a besoin de pre-creer CHUNK streams par
// session sans hitter `StreamLimit`. Reuse le `default_configs()` de
// quiche::h3::testing puis bump streams + data avant `with_configs`.
fn setup_session() -> quiche::h3::testing::Session {
    let (mut config, h3_config) = quiche::h3::testing::Session::default_configs().unwrap();
    // Headroom large : CHUNK=100 streams × ~512 B response = ~50 KB max ;
    // configurer 10× headroom pour absorber variations + pacing.
    config.set_initial_max_streams_bidi(2_000);
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_bidi_local(64 * 1024);
    config.set_initial_max_stream_data_bidi_remote(64 * 1024);
    let mut s = quiche::h3::testing::Session::with_configs(&mut config, &h3_config).unwrap();
    s.handshake().unwrap();
    s
}

// Pre-cree `n` streams cote client (`send_request`) et draine les events
// cote serveur pour que chaque stream soit visible dans `self.streams`
// (pre-condition de `send_response*`). Operation hors region temporisee.
fn prepare_streams(s: &mut quiche::h3::testing::Session, n: usize) -> Vec<u64> {
    let mut streams = Vec::with_capacity(n);
    for _ in 0..n {
        let (stream, _) = s.send_request(true).unwrap();
        // Drainer les events Headers + Finished cote serveur.
        let _ = s.poll_server();
        let _ = s.poll_server();
        streams.push(stream);
    }
    streams
}

// `Header::new` is not const, so we build the array via a small helper called
// once per bench function (outside the timed region).
fn typical_response() -> [Header; 5] {
    [
        Header::new(b":status", b"200"),
        Header::new(b"content-type", b"application/json"),
        Header::new(b"content-length", b"1234"),
        Header::new(b"server", b"zero-io/1.0"),
        Header::new(b"date", b"Thu, 16 Apr 2026 12:00:00 GMT"),
    ]
}

// Compromis entre amortissement du setup (large = mieux) et limite quiche
// `initial_max_streams_bidi` (petit = pas d'OOM stream). 100 est confortable
// sous le default quiche typique.
const CHUNK: usize = 100;

fn bench_send_response_allocating(c: &mut Criterion) {
    let resp = typical_response();
    // E-fix H1/H2: regrouper sous `benchmark_group("h3_send_response")` pour
    // que criterion ecrive `target/criterion/h3_send_response/<fn>/...` et
    // que le prefixe `h3_send_response/` de `bench_check_thresholds.py`
    // dispatche correctement (sans group, criterion place les benches au
    // top-level — `target/criterion/send_response_allocating/` — et le
    // prefixe ne match jamais).
    let mut group = c.benchmark_group("h3_send_response");
    group.bench_function("send_response_allocating", |b| {
        b.iter_custom(|n| {
            let mut total = Duration::ZERO;
            let mut remaining = n as usize;

            while remaining > 0 {
                let take = remaining.min(CHUNK);
                let mut s = setup_session();
                let streams = prepare_streams(&mut s, take);

                // Region temporisee : SEULE la boucle `send_response` est mesuree.
                let start = Instant::now();
                for &stream in &streams {
                    s.server
                        .send_response(&mut s.pipe.server, stream, black_box(&resp), true)
                        .unwrap();
                }
                total += start.elapsed();
                remaining -= take;
            }
            total
        });
    });
    group.finish();
}

fn bench_send_response_with_buf(c: &mut Criterion) {
    let resp = typical_response();
    // E-fix H1/H2: meme group `h3_send_response` que ci-dessus.
    let mut group = c.benchmark_group("h3_send_response");
    group.bench_function("send_response_with_buf", |b| {
        // Buffer pre-alloue, reutilise entre toutes les iterations (zero-alloc).
        let mut qpack_buf = [0u8; 4096];
        b.iter_custom(|n| {
            let mut total = Duration::ZERO;
            let mut remaining = n as usize;

            while remaining > 0 {
                let take = remaining.min(CHUNK);
                let mut s = setup_session();
                let streams = prepare_streams(&mut s, take);

                // Region temporisee : seule la boucle `send_response_with_buf`
                // est mesuree. `qpack_buf` est reutilise (zero-alloc).
                let start = Instant::now();
                for &stream in &streams {
                    s.server
                        .send_response_with_buf(
                            &mut s.pipe.server,
                            stream,
                            black_box(&resp),
                            true,
                            &mut qpack_buf,
                        )
                        .unwrap();
                }
                total += start.elapsed();
                remaining -= take;
            }
            total
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_send_response_allocating,
    bench_send_response_with_buf
);
criterion_main!(benches);
