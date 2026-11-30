//! Reusable compression context for the legacy QUIC frame payload.

use std::cell::RefCell;

thread_local! {
    static COMPRESSOR: RefCell<zstd::bulk::Compressor<'static>> =
        RefCell::new(zstd::bulk::Compressor::new(1).expect("zstd compressor init"));
}

/// Compress `payload` into the reusable `buf` and report whether it became smaller.
pub(crate) fn compress_into(payload: &[u8], level: i32, buf: &mut Vec<u8>) -> bool {
    buf.clear();
    let bound = zstd::zstd_safe::compress_bound(payload.len());
    if buf.capacity() < bound {
        buf.reserve(bound - buf.capacity());
    }
    COMPRESSOR.with(|c| {
        let mut comp = c.borrow_mut();
        let _ = comp.set_compression_level(level);
        match comp.compress_to_buffer(payload, buf) {
            Ok(_) => buf.len() < payload.len(),
            Err(_) => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_into_reuse_buffer() {
        let mut buf = Vec::new();
        for size in [200, 500, 1000, 5000, 300] {
            let data = vec![(size % 256) as u8; size];
            if compress_into(&data, 1, &mut buf) {
                let decompressed = zstd::bulk::decompress(&buf, size).unwrap();
                assert_eq!(decompressed, data);
            }
        }
    }
}
