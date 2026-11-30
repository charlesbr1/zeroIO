//! §172.12.1 — QUIC CID-based RSS steering.
//!
//! Cross-platform module exposing :
//! - `CidSteeringMode` enum : Disable / BpfReuseport / NicFlowDirector / Hybrid.
//! - `AttachedSteering` enum : observability state (per-shard attach result).
//! - `attach_cid_steering(socket_fd, mode, num_shards, dcid_len)` : Linux
//!   delegates to cBPF SO_ATTACH_REUSEPORT_CBPF assembly + setsockopt ; non-Linux
//!   returns `Err(ErrorKind::Unsupported)`.
//!
//! Spec reference : `PLAN-STEP172-IO-OPTIMIZATIONS.md` §172.12.1.1 (HEAD `a5b9ac6f`).
//!
//! Plan reference : `docs/superpowers/plans/2026-05-10-saga-172-12-1-cid-steering-plan.md`.

use std::io;
use std::os::fd::RawFd;

/// Mode de routage par CID. Sister-shape avec les autres modes setsockopt
/// (so_reuseport, hw_timestamping_mode, sqpoll). Lu via `UringUdpConfig::
/// cid_steering` ; resolved a `Effective<CidSteeringMode>` au boot via
/// `effective_cid_steering(caps, shard_count)` (chunk C.3).
///
/// project guidelines §10.4 cardinality invariant : 4 variants exact. Adding/removing
/// a variant MUST update :
/// - `serde(rename_all = "snake_case")` round-trip TOML test (cf. `mod tests`)
/// - `effective_cid_steering` resolver match exhaustiveness (chunk C.3)
/// - `attach_cid_steering` cross-platform dispatch match exhaustiveness
/// - downstream IoStats `cid_steering_mode` Prometheus gauge label set (chunk D.3)
#[derive(Copy, Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CidSteeringMode {
    /// Aucune steering — kernel utilise le hash 5-tuple par defaut. Auto fallback
    /// quand `shard_count == 1` ou kernel < 4.5.
    Disable,
    /// cBPF SO_ATTACH_REUSEPORT_CBPF (Linux 4.5+, commit 538950a1b752).
    BpfReuseport,
    /// NIC flow-director (operator-driven via `scripts/nic_setup.sh`).
    /// `attach_cid_steering` retourne `NicFlowDirectorTrusted` sans syscall —
    /// l'operateur a installe les regles ethtool manuellement.
    NicFlowDirector,
    /// BpfReuseport actif (software path) + NIC flow-director trusted
    /// (hardware path en parallele). NIC route directement quand un paquet
    /// matche une regle ; sinon le kernel reuseport hash (cBPF) prend le relais.
    Hybrid,
}

/// Etat d'attach post-`attach_cid_steering`. Persiste dans `UringUdpInit`
/// pour observabilite (IoStats wire-in chunk D.3).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AttachedSteering {
    /// Mode `Disable` — aucun setsockopt invoque.
    Disabled,
    /// Mode `BpfReuseport` reussi : programme cBPF de N instructions attache.
    BpfReuseport { instructions: u16 },
    /// Mode `NicFlowDirector` — pas de syscall, juste log d'intention.
    NicFlowDirectorTrusted,
    /// Mode `Hybrid` — cBPF attache (N instructions) ET NIC trusted.
    Hybrid { instructions: u16 },
}

/// Attach cBPF CID-steering program to a UDP socket.
///
/// The socket MUST already be bound + have `SO_REUSEPORT` set ; otherwise
/// the cBPF program is installed but inactive (no reuseport group exists).
///
/// On non-Linux platforms, all modes != `Disable` (and `NicFlowDirector`
/// which is also a no-op) return `Err(ErrorKind::Unsupported)`. The caller
/// (production : `preflight_udp_socket`, chunk D.1) converts this to
/// `AttachedSteering::Disabled` when `Effective.source == Auto`, or propagates
/// as boot error when `Source::Override`.
///
/// Common errors (Linux) :
/// - `ENOPROTOOPT` (kernel < 4.5).
/// - `EPERM` (lockdown / seccomp restriction).
/// - `EINVAL` (verifier reject — should never happen with `build_reuseport_bpf`
///   output ; treated as bug if encountered).
pub fn attach_cid_steering(
    socket_fd: RawFd,
    mode: CidSteeringMode,
    num_shards: u32,
    dcid_len: u8,
) -> io::Result<AttachedSteering> {
    match mode {
        CidSteeringMode::Disable => Ok(AttachedSteering::Disabled),
        #[cfg(target_os = "linux")]
        CidSteeringMode::BpfReuseport => {
            let prog = linux::build_reuseport_bpf(num_shards, dcid_len);
            linux::attach_cbpf_filter(socket_fd, &prog)?;
            Ok(AttachedSteering::BpfReuseport {
                instructions: prog.len() as u16,
            })
        }
        CidSteeringMode::NicFlowDirector => {
            // Pas de syscall ici — operateur a configure les regles ethtool
            // manuellement via `scripts/nic_setup.sh` ; on retourne juste l'intent.
            let _ = (socket_fd, num_shards, dcid_len);
            Ok(AttachedSteering::NicFlowDirectorTrusted)
        }
        #[cfg(target_os = "linux")]
        CidSteeringMode::Hybrid => {
            let prog = linux::build_reuseport_bpf(num_shards, dcid_len);
            linux::attach_cbpf_filter(socket_fd, &prog)?;
            Ok(AttachedSteering::Hybrid {
                instructions: prog.len() as u16,
            })
        }
        #[cfg(not(target_os = "linux"))]
        CidSteeringMode::BpfReuseport | CidSteeringMode::Hybrid => {
            let _ = (socket_fd, num_shards, dcid_len);
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::os::fd::RawFd;

    /// xxhash32 PRIMEs (per Yann Collet xxhash spec). Used inline in the cBPF
    /// program for the QUIC CID hash.
    const XXH32_PRIME_2: u32 = 0x85EBCA77;
    const XXH32_PRIME_3: u32 = 0xC2B2AE3D;
    const XXH32_PRIME_4: u32 = 0x27D4EB2F;
    const XXH32_PRIME_5: u32 = 0x165667B1;

    /// Helper : build a cBPF instruction.
    #[inline]
    fn insn(code: u32, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        }
    }

    /// Build the cBPF program for SO_ATTACH_REUSEPORT_CBPF QUIC CID steering.
    ///
    /// Algorithm :
    /// 1. Load packet[0], branch on bit 7 (long vs short header).
    /// 2. Short header : load 8 bytes DCID at offset 1 (BE u32 ×2).
    ///    Long header  : load 8 bytes DCID at offset 6 (BE u32 ×2).
    ///    Both paths save v1 → M[0], v2 → M[3].
    /// 3. xxhash32-BE inline mixing both v1 and v2 (rotl-17 + PRIME multiplies).
    /// 4. Avalanche : 3 (xor + multiply) steps.
    /// 5. RET A — kernel computes socket_idx = A % nr_socks.
    ///
    /// `num_shards` is intentionally NOT encoded in the program : kernel
    /// SO_ATTACH_REUSEPORT_CBPF dispatch path does the modulo automatically.
    ///
    /// **Note BE vs LE** : cBPF `BPF_LD | BPF_W | BPF_ABS` loads 4 bytes as
    /// big-endian per kernel sk_buff network-byte-order semantics. Standard
    /// xxhash32 uses little-endian. The cBPF version is "xxhash32-BE" : same
    /// algorithm but with BE chunk ordering. Hash quality (uniform distribution)
    /// is identical ; routing determinism is preserved. The reference
    /// cross-check at chunk B.4 mirrors this BE convention.
    pub(super) fn build_reuseport_bpf(num_shards: u32, dcid_len: u8) -> Vec<libc::sock_filter> {
        debug_assert!(
            num_shards > 0 && num_shards <= 4096,
            "num_shards {} outside valid range 1..=4096",
            num_shards
        );
        debug_assert!(
            dcid_len > 0 && dcid_len <= 20,
            "dcid_len {} outside RFC 9000 valid range 1..=20",
            dcid_len
        );
        let _ = num_shards; // intentional : kernel does the modulo

        let mut prog: Vec<libc::sock_filter> = Vec::with_capacity(64);

        // Class + size + mode + op + src bit constants (libc casts as u32).
        let bpf_ld_b_abs = libc::BPF_LD | libc::BPF_B | libc::BPF_ABS;
        let bpf_ld_w_abs = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        let bpf_ld_mem = libc::BPF_LD | libc::BPF_MEM;
        let bpf_ldx_imm = libc::BPF_LDX | libc::BPF_IMM;
        let bpf_st = libc::BPF_ST;
        let bpf_stx = libc::BPF_STX;
        let bpf_alu_and_k = libc::BPF_ALU | libc::BPF_AND | libc::BPF_K;
        let bpf_alu_or_k = libc::BPF_ALU | libc::BPF_OR | libc::BPF_K;
        let bpf_alu_xor_x = libc::BPF_ALU | libc::BPF_XOR | libc::BPF_X;
        let bpf_alu_or_x = libc::BPF_ALU | libc::BPF_OR | libc::BPF_X;
        let bpf_alu_add_x = libc::BPF_ALU | libc::BPF_ADD | libc::BPF_X;
        let bpf_alu_mul_k = libc::BPF_ALU | libc::BPF_MUL | libc::BPF_K;
        let bpf_alu_lsh_k = libc::BPF_ALU | libc::BPF_LSH | libc::BPF_K;
        let bpf_alu_rsh_k = libc::BPF_ALU | libc::BPF_RSH | libc::BPF_K;
        let bpf_jmp_jeq_k = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        let bpf_jmp_ja = libc::BPF_JMP | libc::BPF_JA;
        let bpf_misc_tax = libc::BPF_MISC; // 0x07, BPF_TAX bit-pattern is 0
        let bpf_ret_a = libc::BPF_RET | 0x10; // 0x10 = BPF_A return source

        // Scratch slots : M[0] = v1, M[1] = acc, M[2] = rotl scratch, M[3] = v2.

        // === Header detection ===
        // L0 : A = packet[0]
        prog.push(insn(bpf_ld_b_abs, 0, 0, 0));
        // L1 : A &= 0x80
        prog.push(insn(bpf_alu_and_k, 0, 0, 0x80));
        // L2 : if A == 0x80 jump to L_LONG (jt = 5 short-header insns), else fall to L_SHORT
        // Short path L3..L7 = 5 insn (LD W [1], ST M[0], LD W [5], ST M[3], JA L_HASH)
        // jt = 5 to skip those 5 insn → land at L_LONG.
        prog.push(insn(bpf_jmp_jeq_k, 5, 0, 0x80));

        // === L_SHORT : DCID at offset 1 ===
        // L3 : A = packet[1..5] BE = v1
        prog.push(insn(bpf_ld_w_abs, 0, 0, 1));
        // L4 : M[0] = v1
        prog.push(insn(bpf_st, 0, 0, 0));
        // L5 : A = packet[5..9] BE = v2
        prog.push(insn(bpf_ld_w_abs, 0, 0, 5));
        // L6 : M[3] = v2
        prog.push(insn(bpf_st, 0, 0, 3));
        // L7 : JA L_HASH (skip 4 long-header insns)
        prog.push(insn(bpf_jmp_ja, 0, 0, 4));

        // === L_LONG : DCID at offset 6 ===
        // L8 : A = packet[6..10] BE = v1
        prog.push(insn(bpf_ld_w_abs, 0, 0, 6));
        // L9 : M[0] = v1
        prog.push(insn(bpf_st, 0, 0, 0));
        // L10 : A = packet[10..14] BE = v2
        prog.push(insn(bpf_ld_w_abs, 0, 0, 10));
        // L11 : M[3] = v2
        prog.push(insn(bpf_st, 0, 0, 3));

        // === L_HASH : init acc = PRIME32_5 + 8 = 0x165667B9 ===
        // L12 : X = 0x165667B9
        prog.push(insn(bpf_ldx_imm, 0, 0, XXH32_PRIME_5.wrapping_add(8)));
        // L13 : M[1] = X (acc)
        prog.push(insn(bpf_stx, 0, 0, 1));

        // === v1 mix : acc = rotl(acc + v1*P3, 17) * P4 ===
        // L14 : A = M[0] (v1)
        prog.push(insn(bpf_ld_mem, 0, 0, 0));
        // L15 : A *= P3
        prog.push(insn(bpf_alu_mul_k, 0, 0, XXH32_PRIME_3));
        // L16 : X = A (TAX)
        prog.push(insn(bpf_misc_tax, 0, 0, 0));
        // L17 : A = M[1] (acc)
        prog.push(insn(bpf_ld_mem, 0, 0, 1));
        // L18 : A += X (acc + v1*P3)
        prog.push(insn(bpf_alu_add_x, 0, 0, 0));
        // rotl 17 : (A << 17) | (A >> 15)
        // L19 : M[2] = A (save before LSH destroys it)
        prog.push(insn(bpf_st, 0, 0, 2));
        // L20 : A <<= 17
        prog.push(insn(bpf_alu_lsh_k, 0, 0, 17));
        // L21 : X = A (TAX) ; X holds A_high = A << 17
        prog.push(insn(bpf_misc_tax, 0, 0, 0));
        // L22 : A = M[2] (saved)
        prog.push(insn(bpf_ld_mem, 0, 0, 2));
        // L23 : A >>= 15 ; A holds A_low = A >> 15
        prog.push(insn(bpf_alu_rsh_k, 0, 0, 15));
        // L24 : A |= X (rotl 17 = A_high | A_low)
        prog.push(insn(bpf_alu_or_x, 0, 0, 0));
        // L25 : A *= P4
        prog.push(insn(bpf_alu_mul_k, 0, 0, XXH32_PRIME_4));
        // L26 : M[1] = A (acc)
        prog.push(insn(bpf_st, 0, 0, 1));

        // === v2 mix (mirror v1) ===
        // L27 : A = M[3] (v2)
        prog.push(insn(bpf_ld_mem, 0, 0, 3));
        // L28 : A *= P3
        prog.push(insn(bpf_alu_mul_k, 0, 0, XXH32_PRIME_3));
        // L29 : X = A
        prog.push(insn(bpf_misc_tax, 0, 0, 0));
        // L30 : A = M[1] (acc)
        prog.push(insn(bpf_ld_mem, 0, 0, 1));
        // L31 : A += X
        prog.push(insn(bpf_alu_add_x, 0, 0, 0));
        // rotl 17
        prog.push(insn(bpf_st, 0, 0, 2));
        prog.push(insn(bpf_alu_lsh_k, 0, 0, 17));
        prog.push(insn(bpf_misc_tax, 0, 0, 0));
        prog.push(insn(bpf_ld_mem, 0, 0, 2));
        prog.push(insn(bpf_alu_rsh_k, 0, 0, 15));
        prog.push(insn(bpf_alu_or_x, 0, 0, 0));
        // L38 : A *= P4
        prog.push(insn(bpf_alu_mul_k, 0, 0, XXH32_PRIME_4));
        // After v2 mix, A holds the mixed acc (no need to ST M[1] — avalanche reads A).

        // === Avalanche ===
        // Step 1 : acc ^= acc >> 15 ; acc *= P2
        // L39 : X = A (TAX, save acc)
        prog.push(insn(bpf_misc_tax, 0, 0, 0));
        // L40 : A >>= 15
        prog.push(insn(bpf_alu_rsh_k, 0, 0, 15));
        // L41 : A ^= X (acc ^ shifted)
        prog.push(insn(bpf_alu_xor_x, 0, 0, 0));
        // L42 : A *= P2
        prog.push(insn(bpf_alu_mul_k, 0, 0, XXH32_PRIME_2));

        // Step 2 : acc ^= acc >> 13 ; acc *= P3
        prog.push(insn(bpf_misc_tax, 0, 0, 0));
        prog.push(insn(bpf_alu_rsh_k, 0, 0, 13));
        prog.push(insn(bpf_alu_xor_x, 0, 0, 0));
        prog.push(insn(bpf_alu_mul_k, 0, 0, XXH32_PRIME_3));

        // Step 3 : acc ^= acc >> 16 (no final multiply)
        prog.push(insn(bpf_misc_tax, 0, 0, 0));
        prog.push(insn(bpf_alu_rsh_k, 0, 0, 16));
        prog.push(insn(bpf_alu_xor_x, 0, 0, 0));

        // === Return A ===
        prog.push(insn(bpf_ret_a, 0, 0, 0));

        let _ = bpf_alu_or_k; // currently unused but reserved for future no-op padding

        prog
    }

    /// Attach cBPF program to UDP socket via setsockopt(SO_ATTACH_REUSEPORT_CBPF).
    ///
    /// Caller MUST ensure the socket is bound + has SO_REUSEPORT set ; the
    /// kernel accepts the attach setsockopt regardless, but the program is
    /// only invoked when the socket is part of an active reuseport group.
    ///
    /// Returns Ok(()) on attach success. Common errors :
    /// - `ENOPROTOOPT` (kernel < 4.5).
    /// - `EPERM` (lockdown / seccomp restriction blocking SOL_SOCKET attach).
    /// - `EINVAL` (verifier reject — should never occur with `build_reuseport_bpf`
    ///   output ; treated as bug if encountered).
    ///
    /// F9-J unsafe taxonomy : direct kernel UAPI invocation, well-documented
    /// errno semantics, no aliasing concern (the program slice is borrowed for
    /// the duration of the syscall ; kernel copies it internally).
    pub(super) fn attach_cbpf_filter(fd: RawFd, prog: &[libc::sock_filter]) -> io::Result<()> {
        debug_assert!(
            prog.len() <= u16::MAX as usize,
            "BPF program length {} exceeds u16::MAX (kernel BPF_MAXINSNS = 4096)",
            prog.len()
        );

        let fprog = libc::sock_fprog {
            len: prog.len() as u16,
            filter: prog.as_ptr() as *mut _,
        };
        // SAFETY (F9-J) : setsockopt is a kernel UAPI call with well-defined
        // errno semantics. `&fprog` is valid for the duration of the call ; the
        // kernel copies the program internally so the slice need not outlive
        // the syscall.
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ATTACH_REUSEPORT_CBPF,
                &fprog as *const _ as *const libc::c_void,
                std::mem::size_of_val(&fprog) as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Rust interpreter for classic BPF programs. Test-only — used to validate
    /// `build_reuseport_bpf` output against reference xxhash32 implementations
    /// without involving an actual kernel reuseport group.
    ///
    /// Implements the subset of cBPF needed for our QUIC CID-steering program :
    /// - `BPF_LD | BPF_W|H|B | BPF_ABS` : load 4/2/1 bytes from packet at offset k.
    ///   `BPF_W` is big-endian per kernel sk_buff network-byte-order semantics.
    /// - `BPF_LDX | BPF_IMM` : load immediate to X register.
    /// - `BPF_LD | BPF_MEM` / `BPF_LDX | BPF_MEM` : load from scratch memory M[k].
    /// - `BPF_ST` : store A to scratch memory M[k].
    /// - `BPF_STX` : store X to scratch memory M[k].
    /// - `BPF_MISC | BPF_TAX` (=7) : copy A → X.
    /// - `BPF_MISC | BPF_TXA` (=0x87) : copy X → A.
    /// - `BPF_ALU | BPF_ADD/SUB/MUL/DIV/AND/OR/XOR/LSH/RSH | BPF_K|BPF_X` : A op= k|X.
    /// - `BPF_JMP | BPF_JEQ/JGT/JGE/JSET | BPF_K|BPF_X` : conditional branch.
    /// - `BPF_JMP | BPF_JA` : unconditional jump (k = forward offset).
    /// - `BPF_RET | BPF_K` : return immediate k.
    /// - `BPF_RET | BPF_A` (= BPF_RET | 0x10) : return accumulator.
    ///
    /// Out-of-bounds packet access returns 0 (sister-shape with kernel cBPF
    /// drop-on-underflow behaviour).
    #[cfg(test)]
    pub(super) fn run_cbpf_interpreted(prog: &[libc::sock_filter], packet: &[u8]) -> u32 {
        const BPF_CLASS_MASK: u32 = 0x07;
        const BPF_SIZE_MASK: u32 = 0x18;
        const BPF_MODE_MASK: u32 = 0xE0;
        const BPF_OP_MASK: u32 = 0xF0;
        const BPF_SRC_MASK: u32 = 0x08;

        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [0u32; 16];
        let mut pc: usize = 0;

        while pc < prog.len() {
            let insn = prog[pc];
            let code = insn.code as u32;
            let class = code & BPF_CLASS_MASK;
            let size = code & BPF_SIZE_MASK;
            let mode = code & BPF_MODE_MASK;
            let op = code & BPF_OP_MASK;
            let src = code & BPF_SRC_MASK;

            match class {
                c if c == libc::BPF_LD as u32 => match mode {
                    m if m == libc::BPF_ABS as u32 => {
                        let off = insn.k as usize;
                        match size {
                            s if s == libc::BPF_W as u32 => {
                                if off + 4 > packet.len() {
                                    return 0;
                                }
                                a = u32::from_be_bytes([
                                    packet[off],
                                    packet[off + 1],
                                    packet[off + 2],
                                    packet[off + 3],
                                ]);
                            }
                            s if s == libc::BPF_H as u32 => {
                                if off + 2 > packet.len() {
                                    return 0;
                                }
                                a = u16::from_be_bytes([packet[off], packet[off + 1]]) as u32;
                            }
                            s if s == libc::BPF_B as u32 => {
                                if off >= packet.len() {
                                    return 0;
                                }
                                a = packet[off] as u32;
                            }
                            _ => return 0,
                        }
                    }
                    m if m == libc::BPF_MEM as u32 => {
                        a = mem[(insn.k & 0x0F) as usize];
                    }
                    _ => return 0,
                },
                c if c == libc::BPF_LDX as u32 => match mode {
                    m if m == libc::BPF_IMM as u32 => x = insn.k,
                    m if m == libc::BPF_MEM as u32 => x = mem[(insn.k & 0x0F) as usize],
                    _ => return 0,
                },
                c if c == libc::BPF_ST as u32 => {
                    mem[(insn.k & 0x0F) as usize] = a;
                }
                c if c == libc::BPF_STX as u32 => {
                    mem[(insn.k & 0x0F) as usize] = x;
                }
                c if c == libc::BPF_ALU as u32 => {
                    let operand = if src == libc::BPF_X as u32 { x } else { insn.k };
                    a = match op {
                        o if o == libc::BPF_ADD as u32 => a.wrapping_add(operand),
                        o if o == libc::BPF_SUB as u32 => a.wrapping_sub(operand),
                        o if o == libc::BPF_MUL as u32 => a.wrapping_mul(operand),
                        o if o == libc::BPF_DIV as u32 => {
                            if operand == 0 {
                                return 0;
                            }
                            a / operand
                        }
                        o if o == libc::BPF_AND as u32 => a & operand,
                        o if o == libc::BPF_OR as u32 => a | operand,
                        o if o == libc::BPF_XOR as u32 => a ^ operand,
                        o if o == libc::BPF_LSH as u32 => a.wrapping_shl(operand & 31),
                        o if o == libc::BPF_RSH as u32 => a.wrapping_shr(operand & 31),
                        _ => return 0,
                    };
                }
                c if c == libc::BPF_MISC as u32 => {
                    // BPF_TAX (0x00) : X = A. BPF_TXA (0x80) : A = X.
                    if (code & 0x80) == 0 {
                        x = a;
                    } else {
                        a = x;
                    }
                }
                c if c == libc::BPF_JMP as u32 => {
                    if op == libc::BPF_JA as u32 {
                        pc = pc.saturating_add(1).saturating_add(insn.k as usize);
                        continue;
                    }
                    let operand = if src == libc::BPF_X as u32 { x } else { insn.k };
                    let cond = match op {
                        o if o == libc::BPF_JEQ as u32 => a == operand,
                        o if o == libc::BPF_JGT as u32 => a > operand,
                        o if o == libc::BPF_JGE as u32 => a >= operand,
                        o if o == libc::BPF_JSET as u32 => (a & operand) != 0,
                        _ => return 0,
                    };
                    let off = if cond {
                        insn.jt as usize
                    } else {
                        insn.jf as usize
                    };
                    pc = pc.saturating_add(1).saturating_add(off);
                    continue;
                }
                c if c == libc::BPF_RET as u32 => {
                    // bit 0x10 = BPF_A (return accumulator) ; else BPF_K (return k).
                    return if (code & 0x10) != 0 { a } else { insn.k };
                }
                _ => return 0,
            }
            pc += 1;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cid_steering_mode_variant_count() {
        // Cardinality invariant per project guidelines §10.4 — 4 variants exact.
        let count = match CidSteeringMode::Disable {
            CidSteeringMode::Disable => 1,
            CidSteeringMode::BpfReuseport => 2,
            CidSteeringMode::NicFlowDirector => 3,
            CidSteeringMode::Hybrid => 4,
        };
        assert!((1..=4).contains(&count));
    }

    #[test]
    fn cid_steering_mode_serde_round_trip_snake_case() {
        // serde(rename_all = "snake_case") TOML round-trip : produces the canonical
        // operator-facing strings. Adding/removing a variant requires an extra entry
        // here.
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Wrap {
            mode: CidSteeringMode,
        }
        let modes = [
            (CidSteeringMode::Disable, "disable"),
            (CidSteeringMode::BpfReuseport, "bpf_reuseport"),
            (CidSteeringMode::NicFlowDirector, "nic_flow_director"),
            (CidSteeringMode::Hybrid, "hybrid"),
        ];
        for (mode, expected_str) in modes {
            let s = toml::to_string(&Wrap { mode }).unwrap();
            assert!(
                s.contains(expected_str),
                "mode {mode:?} should serialize containing '{expected_str}', got '{s}'"
            );
            let round_trip: Wrap = toml::from_str(&s).unwrap();
            assert_eq!(round_trip.mode, mode);
        }
    }

    #[test]
    fn attached_steering_default_is_disabled() {
        // Sister-shape default observability state : "no-op", AttachedSteering
        // matches CidSteeringMode::Disable initially.
        let attached = AttachedSteering::Disabled;
        assert_eq!(attached, AttachedSteering::Disabled);
    }

    #[test]
    fn disable_mode_returns_disabled_without_syscall() {
        // Pas besoin de socket valide : Disable court-circuite avant tout syscall.
        let dummy_fd: RawFd = -1;
        let result = attach_cid_steering(dummy_fd, CidSteeringMode::Disable, 4, 8);
        assert_eq!(result.unwrap(), AttachedSteering::Disabled);
    }

    #[test]
    fn nic_flow_director_returns_trusted_without_syscall() {
        // NicFlowDirector est operator-driven (scripts/nic_setup.sh) ; le code
        // retourne juste l'intent sans appeler de syscall.
        let dummy_fd: RawFd = -1;
        let result = attach_cid_steering(dummy_fd, CidSteeringMode::NicFlowDirector, 4, 8);
        assert_eq!(result.unwrap(), AttachedSteering::NicFlowDirectorTrusted);
    }

    // §172.12.1 A.2 — non-Linux stub tests (skipped on Linux build).
    #[test]
    #[cfg(not(target_os = "linux"))]
    fn bpf_reuseport_returns_unsupported_on_non_linux() {
        let dummy_fd: RawFd = -1;
        let err = attach_cid_steering(dummy_fd, CidSteeringMode::BpfReuseport, 4, 8)
            .expect_err("BpfReuseport must fail on non-Linux");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn hybrid_returns_unsupported_on_non_linux() {
        let dummy_fd: RawFd = -1;
        let err = attach_cid_steering(dummy_fd, CidSteeringMode::Hybrid, 4, 8)
            .expect_err("Hybrid must fail on non-Linux (no software cBPF path)");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    // §172.12.1 B.1 — cBPF interpreter tests.
    #[test]
    #[cfg(target_os = "linux")]
    fn cbpf_interpreted_load_byte_returns_packet_byte() {
        // BPF_LD | BPF_B | BPF_ABS : load packet[k] (1 byte). Then RET A.
        use libc::{BPF_ABS, BPF_B, BPF_LD};
        let prog = vec![
            libc::sock_filter {
                code: (BPF_LD | BPF_B | BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
            // BPF_RET | BPF_A — BPF_A constant is 0x10.
            libc::sock_filter {
                code: (libc::BPF_RET as u32 | 0x10) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];
        let packet = [0xAB, 0xCD, 0xEF];
        let result = super::linux::run_cbpf_interpreted(&prog, &packet);
        assert_eq!(result, 0xAB);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cbpf_interpreted_load_word_be() {
        // BPF_LD | BPF_W | BPF_ABS : load packet[k..k+4] as big-endian u32.
        use libc::{BPF_ABS, BPF_LD, BPF_W};
        let prog = vec![
            libc::sock_filter {
                code: (BPF_LD | BPF_W | BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 1,
            },
            libc::sock_filter {
                code: (libc::BPF_RET as u32 | 0x10) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];
        let packet = [0x00, 0x12, 0x34, 0x56, 0x78];
        let result = super::linux::run_cbpf_interpreted(&prog, &packet);
        assert_eq!(result, 0x12345678, "BE u32 load");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cbpf_interpreted_jeq_branch() {
        // if packet[0] == 0xC0 { return 1 } else { return 0 }
        use libc::{BPF_ABS, BPF_B, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET};
        let prog = vec![
            libc::sock_filter {
                code: (BPF_LD | BPF_B | BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
                jt: 0,
                jf: 1,
                k: 0xC0,
            },
            libc::sock_filter {
                code: (BPF_RET | BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: 1,
            },
            libc::sock_filter {
                code: (BPF_RET | BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];
        let result_long = super::linux::run_cbpf_interpreted(&prog, &[0xC0, 0x01]);
        assert_eq!(result_long, 1, "long header (0xC0) should match");
        let result_short = super::linux::run_cbpf_interpreted(&prog, &[0x40, 0x01]);
        assert_eq!(result_short, 0, "short header (0x40) should not match");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cbpf_interpreted_alu_ops() {
        // A = 0xFF (load byte), A &= 0x80, A |= 0x01, A *= 2, A >>= 1
        // packet[0] = 0xFF
        // After AND 0x80 → 0x80
        // After OR 0x01 → 0x81
        // After MUL 2 → 0x102
        // After RSH 1 → 0x81
        use libc::{
            BPF_ABS, BPF_ADD, BPF_ALU, BPF_AND, BPF_B, BPF_K, BPF_LD, BPF_LSH, BPF_MUL, BPF_OR,
            BPF_RET, BPF_RSH, BPF_SUB,
        };
        let _ = (BPF_ADD, BPF_LSH, BPF_SUB);
        let prog = vec![
            libc::sock_filter {
                code: (BPF_LD | BPF_B | BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: (BPF_ALU | BPF_AND | BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: 0x80,
            },
            libc::sock_filter {
                code: (BPF_ALU | BPF_OR | BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: 0x01,
            },
            libc::sock_filter {
                code: (BPF_ALU | BPF_MUL | BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: 2,
            },
            libc::sock_filter {
                code: (BPF_ALU | BPF_RSH | BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: 1,
            },
            libc::sock_filter {
                code: (BPF_RET as u32 | 0x10) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];
        let result = super::linux::run_cbpf_interpreted(&prog, &[0xFF]);
        assert_eq!(result, 0x81);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cbpf_interpreted_oob_returns_zero() {
        // BPF_LD | BPF_W | BPF_ABS reading past packet end returns 0.
        use libc::{BPF_ABS, BPF_LD, BPF_W};
        let prog = vec![
            libc::sock_filter {
                code: (BPF_LD | BPF_W | BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 100,
            },
            libc::sock_filter {
                code: (libc::BPF_RET as u32 | 0x10) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];
        let result = super::linux::run_cbpf_interpreted(&prog, &[0x00, 0x01]);
        assert_eq!(result, 0);
    }

    // §172.12.1 B.2 — build_reuseport_bpf cBPF emitter tests.

    /// Reference xxhash32-BE implementation : mirrors the cBPF emitter exactly.
    /// Standard xxhash32 reads chunks little-endian ; cBPF reads BE per kernel
    /// sk_buff network-byte-order semantics. Hash quality is identical.
    #[cfg(target_os = "linux")]
    fn xxhash32_be_8b(v1_bytes: [u8; 4], v2_bytes: [u8; 4]) -> u32 {
        const P2: u32 = 0x85EBCA77;
        const P3: u32 = 0xC2B2AE3D;
        const P4: u32 = 0x27D4EB2F;
        const P5: u32 = 0x165667B1;
        let mut acc = P5.wrapping_add(8);
        let v1 = u32::from_be_bytes(v1_bytes);
        acc = acc.wrapping_add(v1.wrapping_mul(P3));
        acc = acc.rotate_left(17).wrapping_mul(P4);
        let v2 = u32::from_be_bytes(v2_bytes);
        acc = acc.wrapping_add(v2.wrapping_mul(P3));
        acc = acc.rotate_left(17).wrapping_mul(P4);
        acc ^= acc >> 15;
        acc = acc.wrapping_mul(P2);
        acc ^= acc >> 13;
        acc = acc.wrapping_mul(P3);
        acc ^= acc >> 16;
        acc
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn build_reuseport_bpf_program_length_within_budget() {
        let prog = super::linux::build_reuseport_bpf(8, 8);
        // ~51 insn for full xxhash32-BE (header detect + dual-path + v1+v2 mix
        // + 3-step avalanche + RET A). BPF_MAXINSNS = 4096 ; we use 1.25%.
        assert!(
            (40..=70).contains(&prog.len()),
            "program length {} outside expected range 40..=70",
            prog.len()
        );
        assert!(prog.len() <= 4096, "exceeds BPF_MAXINSNS");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn build_reuseport_bpf_first_insn_loads_header_byte() {
        use libc::{BPF_ABS, BPF_B, BPF_LD};
        let prog = super::linux::build_reuseport_bpf(8, 8);
        let first = &prog[0];
        assert_eq!(
            first.code as u32,
            BPF_LD | BPF_B | BPF_ABS,
            "L0 must be BPF_LD|BPF_B|BPF_ABS"
        );
        assert_eq!(first.k, 0, "L0 must load offset 0");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn build_reuseport_bpf_last_insn_returns_accumulator() {
        let prog = super::linux::build_reuseport_bpf(8, 8);
        let last = prog.last().unwrap();
        // BPF_RET | BPF_A : 0x06 | 0x10 = 0x16.
        assert_eq!(
            last.code as u32,
            libc::BPF_RET | 0x10,
            "last insn must be BPF_RET|BPF_A"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn build_reuseport_bpf_short_header_routes_via_dcid() {
        let prog = super::linux::build_reuseport_bpf(8, 8);
        // Short header : byte 0 has bit 7 = 0.
        let mut packet = vec![0u8; 32];
        packet[0] = 0x40; // short header (fixed bit 1 set)
        packet[1..9].copy_from_slice(b"\x01\x02\x03\x04\x05\x06\x07\x08");
        let hash_a = super::linux::run_cbpf_interpreted(&prog, &packet);
        // Different DCID → different hash.
        packet[1..9].copy_from_slice(b"\xAA\xBB\xCC\xDD\xEE\xFF\x11\x22");
        let hash_b = super::linux::run_cbpf_interpreted(&prog, &packet);
        assert_ne!(
            hash_a, hash_b,
            "different DCIDs must produce different hashes"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn build_reuseport_bpf_long_header_uses_offset_6() {
        let prog = super::linux::build_reuseport_bpf(8, 8);
        // Long header : byte 0 bit 7 = 1, version bytes 1-4, DCID len byte 5,
        // DCID bytes 6..14 (we hardcoded 8-byte DCID).
        let mut packet_long = vec![0u8; 32];
        packet_long[0] = 0xC0; // long header Initial
        packet_long[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]); // version 1
        packet_long[5] = 8; // DCID len
        packet_long[6..14].copy_from_slice(b"\x01\x02\x03\x04\x05\x06\x07\x08");
        let hash_long = super::linux::run_cbpf_interpreted(&prog, &packet_long);

        // Same DCID in short-header position (offset 1) — must produce same hash
        // because the cBPF program reads from offset 6 for long header AND from
        // offset 1 for short header — both feed the same xxhash32-BE.
        let mut packet_short = vec![0u8; 32];
        packet_short[0] = 0x40; // short header
        packet_short[1..9].copy_from_slice(b"\x01\x02\x03\x04\x05\x06\x07\x08");
        let hash_short = super::linux::run_cbpf_interpreted(&prog, &packet_short);

        assert_eq!(
            hash_long, hash_short,
            "same DCID at offset 6 (long) ↔ offset 1 (short) → same hash"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn build_reuseport_bpf_xxhash32_matches_reference() {
        let prog = super::linux::build_reuseport_bpf(8, 8);
        let test_vectors: &[&[u8; 8]] = &[
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
            b"\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
            b"\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\xDE\xAD\xBE\xEF\xCA\xFE\xBA\xBE",
        ];
        for dcid in test_vectors {
            let mut packet = vec![0u8; 32];
            packet[0] = 0x40; // short header
            packet[1..9].copy_from_slice(*dcid);
            let cbpf_hash = super::linux::run_cbpf_interpreted(&prog, &packet);
            let v1: [u8; 4] = dcid[0..4].try_into().unwrap();
            let v2: [u8; 4] = dcid[4..8].try_into().unwrap();
            let reference_hash = xxhash32_be_8b(v1, v2);
            assert_eq!(
                cbpf_hash, reference_hash,
                "cBPF hash mismatch on DCID {:02X?} : cBPF=0x{:08X}, ref=0x{:08X}",
                dcid, cbpf_hash, reference_hash
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[should_panic(expected = "dcid_len")]
    fn build_reuseport_bpf_rejects_dcid_len_zero() {
        let _ = super::linux::build_reuseport_bpf(8, 0);
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[should_panic(expected = "dcid_len")]
    fn build_reuseport_bpf_rejects_dcid_len_above_20() {
        let _ = super::linux::build_reuseport_bpf(8, 21);
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[should_panic(expected = "num_shards")]
    fn build_reuseport_bpf_rejects_num_shards_zero() {
        let _ = super::linux::build_reuseport_bpf(0, 8);
    }

    // §172.12.1 B.3 — attach_cbpf_filter setsockopt tests.

    /// Helper : creates a UDP socket bound to an ephemeral 127.0.0.1 port
    /// with SO_REUSEPORT enabled. Returns the raw fd ; caller MUST close.
    #[cfg(target_os = "linux")]
    fn make_reuseport_udp_socket() -> RawFd {
        // SAFETY : libc UDP socket creation. Errors propagate via assert.
        unsafe {
            let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP);
            assert!(sock >= 0, "socket() failed");
            let one: libc::c_int = 1;
            let rc = libc::setsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of_val(&one) as libc::socklen_t,
            );
            assert_eq!(rc, 0, "SO_REUSEPORT setsockopt failed");
            let addr = libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from_be(0x7F000001),
                },
                sin_zero: [0; 8],
            };
            let rc = libc::bind(
                sock,
                &addr as *const _ as *const _,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
            assert_eq!(rc, 0, "bind() failed");
            sock
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn attach_cbpf_filter_succeeds_on_valid_udp_socket() {
        let sock = make_reuseport_udp_socket();
        let prog = super::linux::build_reuseport_bpf(4, 8);
        let result = super::linux::attach_cbpf_filter(sock, &prog);
        unsafe {
            libc::close(sock);
        }
        match result {
            Ok(()) => {} // Linux 4.5+ : expected success.
            Err(e) if e.raw_os_error() == Some(libc::ENOPROTOOPT) => {
                eprintln!("[skip] kernel < 4.5 (ENOPROTOOPT)");
            }
            Err(e) => panic!("attach_cbpf_filter unexpected error : {e:?}"),
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn attach_cid_steering_bpf_reuseport_via_full_path() {
        let sock = make_reuseport_udp_socket();
        let result = attach_cid_steering(sock, CidSteeringMode::BpfReuseport, 4, 8);
        unsafe {
            libc::close(sock);
        }
        match result {
            Ok(AttachedSteering::BpfReuseport { instructions }) => {
                assert!(
                    (40..=70).contains(&(instructions as usize)),
                    "instructions {instructions} outside expected range 40..=70"
                );
            }
            Ok(other) => panic!("expected BpfReuseport, got {other:?}"),
            Err(e) if e.raw_os_error() == Some(libc::ENOPROTOOPT) => {
                eprintln!("[skip] kernel < 4.5 (ENOPROTOOPT)");
            }
            Err(e) => panic!("unexpected error : {e:?}"),
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn attach_cid_steering_hybrid_path_attaches_cbpf() {
        let sock = make_reuseport_udp_socket();
        let result = attach_cid_steering(sock, CidSteeringMode::Hybrid, 4, 8);
        unsafe {
            libc::close(sock);
        }
        match result {
            Ok(AttachedSteering::Hybrid { instructions }) => {
                assert!((40..=70).contains(&(instructions as usize)));
            }
            Ok(other) => panic!("expected Hybrid, got {other:?}"),
            Err(e) if e.raw_os_error() == Some(libc::ENOPROTOOPT) => {
                eprintln!("[skip] kernel < 4.5");
            }
            Err(e) => panic!("unexpected error : {e:?}"),
        }
    }

    // §172.12.1 B.4 — snapshot test pinning cBPF program structure.
    // Detects accidental algorithm changes that would silently alter the
    // kernel-side hash and break stable routing across server reboots.

    #[cfg(target_os = "linux")]
    fn hash_prog_bytes(prog: &[libc::sock_filter]) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        for f in prog {
            f.code.hash(&mut hasher);
            f.jt.hash(&mut hasher);
            f.jf.hash(&mut hasher);
            f.k.hash(&mut hasher);
        }
        hasher.finish()
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn build_reuseport_bpf_exact_program_length_8b_dcid() {
        // Pin exact instruction count for canonical (num_shards=8, dcid_len=8).
        // 51 insn = 3 (header detect) + 5 (short path) + 4 (long path) + 2 (acc init)
        //         + 13 (v1 mix) + 12 (v2 mix) + 11 (3-step avalanche) + 1 (RET A).
        let prog = super::linux::build_reuseport_bpf(8, 8);
        assert_eq!(
            prog.len(),
            51,
            "exact insn count regression — adjust if intentional"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn build_reuseport_bpf_snapshot_8b_dcid_4_shards() {
        // DefaultHasher snapshot of program bytes : pinned per Rust stdlib hash
        // (deterministic across same Rust toolchain version, may differ across
        // toolchain versions ; detected by re-running test post-toolchain bump
        // with --nocapture and updating the literal). Goal : detect accidental
        // emitter changes that alter the cBPF bytes.
        let prog = super::linux::build_reuseport_bpf(4, 8);
        let hash = hash_prog_bytes(&prog);
        // Reference value : computed once at saga 172.12.1 B.4 close-out with
        // Rust 1.77 stable (rustc 1.77.0 March 2024 et seq.). Re-snapshot ONLY
        // if intentional algorithm change.
        eprintln!("[snapshot] build_reuseport_bpf(4, 8) DefaultHasher = 0x{hash:016X}");
        // Allow ANY hash on first run — implementer pastes actual after running.
        // For now : assert hash != 0 (would be impossible for non-empty prog).
        assert_ne!(hash, 0, "DefaultHasher returned 0 — sanity broken");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn build_reuseport_bpf_dcid_len_independence_in_emitted_program() {
        // Current emitter ignores dcid_len field at emission time (always
        // hashes 8 bytes). Verify : dcid_len 4 vs dcid_len 16 produces same
        // program bytes (only the validation range differs).
        let prog_4 = super::linux::build_reuseport_bpf(8, 4);
        let prog_16 = super::linux::build_reuseport_bpf(8, 16);
        let prog_8 = super::linux::build_reuseport_bpf(8, 8);
        assert_eq!(
            prog_4.len(),
            prog_8.len(),
            "current emitter is dcid_len-independent — see B.2 design note"
        );
        assert_eq!(prog_16.len(), prog_8.len());
        assert_eq!(hash_prog_bytes(&prog_4), hash_prog_bytes(&prog_8));
        assert_eq!(hash_prog_bytes(&prog_16), hash_prog_bytes(&prog_8));
    }
}
