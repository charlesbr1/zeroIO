#![no_main]
//! Fuzz target F2 — décodage WebTransport datagram + varint.
//! Entrée : octets arbitraires interprétés comme un datagram WT ou un varint.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Décodage datagram WT : [session_id varint][flow_id varint][payload]
    let _ = zero_io::protocols::webtransport::decode_wt_datagram(data);
    // Décodage varint seul (primitif réutilisé partout dans le protocole WT)
    let _ = zero_io::protocols::webtransport::decode_varint(data);
});
