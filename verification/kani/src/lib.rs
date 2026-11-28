//! Bounded formal proofs (Kani) for the ckb-agility hybrid lock.
//!
//! Scope: our own Rust code. The crypto libraries, molecule, blake2b, and the
//! ckb-std syscalls are replaced by stubs or models (see `models.rs` and
//! docs/formal-verification/report.md). Run with `make verify` (one proof at a
//! time, each under a memory cap).
#![allow(dead_code)]

pub mod models;

#[cfg(kani)]
mod verify_lock_proofs {
    //! `verify_lock`: the final accept/reject decision.
    use agility_lock_core::{ARGS_LEN, Error, LOCK_LEN, PUBKEYS_LEN, verify_lock};
    use agility_lock_core::agility_crypto::{HAETAE_PK_LEN, HAETAE_SIG_LEN, QRUOV_PK_LEN, QRUOV_SIG_LEN};

    // What each stub saw: the address and length of each slice, and the answer it gave.
    static mut BASE: usize = 0;
    static mut HASH_IN: Option<(usize, usize, usize, usize)> = None;
    static mut HASH_OUT: [u8; 32] = [0; 32];
    static mut H: Option<(usize, usize, usize, bool)> = None;
    static mut Q: Option<(usize, usize, usize, bool)> = None;
    static mut MSG: usize = 0;

    fn off(p: &[u8]) -> usize { p.as_ptr() as usize - unsafe { BASE } }

    fn hash_stub(a: &[u8], b: &[u8]) -> [u8; 32] {
        let out: [u8; 32] = kani::any();
        unsafe { HASH_IN = Some((off(a), a.len(), off(b), b.len())); HASH_OUT = out; }
        out
    }
    fn haetae_stub(pk: &[u8], m: &[u8], s: &[u8]) -> bool {
        assert!(m.as_ptr() as usize == unsafe { MSG } && m.len() == 32);
        let r: bool = kani::any();
        unsafe { H = Some((off(pk), pk.len(), off(s), r)); }
        assert!(s.len() == HAETAE_SIG_LEN);
        r
    }
    fn qruov_stub(pk: &[u8], m: &[u8], s: &[u8]) -> bool {
        assert!(m.as_ptr() as usize == unsafe { MSG } && m.len() == 32);
        let r: bool = kani::any();
        unsafe { Q = Some((off(pk), pk.len(), off(s), r)); }
        assert!(s.len() == QRUOV_SIG_LEN);
        r
    }

    /// Ok exactly when: args are 32 bytes, the lock is LOCK_LEN bytes, the hash of
    /// the two public-key slices equals args, and both verifiers return true.
    /// Each call gets the documented slice of the lock and the same message.
    /// Error precedence matches the exit codes 20, 22, 23, 24, 25.
    #[kani::proof]
    #[kani::stub(agility_lock_core::pubkey_hash, hash_stub)]
    #[kani::stub(agility_crypto::haetae_verify, haetae_stub)]
    #[kani::stub(agility_crypto::qruov_verify, qruov_stub)]
    fn verify_lock_exact_decision() {
        let args_len: usize = kani::any();
        kani::assume(args_len <= 64);
        let lock_len: usize = kani::any();
        kani::assume(lock_len <= 16 || (lock_len >= LOCK_LEN - 2 && lock_len <= LOCK_LEN + 2));
        let args_bytes: [u8; 64] = kani::any();
        let args = &args_bytes[..args_len];
        let lock = vec![0u8; lock_len];
        let msg: [u8; 32] = kani::any();
        unsafe { BASE = lock.as_ptr() as usize; MSG = msg.as_ptr() as usize; }

        let r = verify_lock(args, &lock, &msg);

        let (hin, hout, h, q) = unsafe { (HASH_IN, HASH_OUT, H, Q) };
        if args_len != ARGS_LEN {
            assert!(r == Err(Error::ArgsLength) && hin.is_none() && h.is_none() && q.is_none());
        } else if lock_len != LOCK_LEN {
            assert!(r == Err(Error::LockLength) && hin.is_none() && h.is_none() && q.is_none());
        } else {
            assert!(hin == Some((0, HAETAE_PK_LEN, HAETAE_PK_LEN, QRUOV_PK_LEN)));
            if hout[..] != *args {
                assert!(r == Err(Error::PubkeyHash) && h.is_none() && q.is_none());
            } else {
                let (hpk, hpk_len, hsig, hok) = h.unwrap();
                assert!(hpk == 0 && hpk_len == HAETAE_PK_LEN && hsig == PUBKEYS_LEN);
                if !hok {
                    assert!(r == Err(Error::HaetaeSignature) && q.is_none());
                } else {
                    let (qpk, qpk_len, qsig, qok) = q.unwrap();
                    assert!(qpk == HAETAE_PK_LEN && qpk_len == QRUOV_PK_LEN);
                    assert!(qsig == PUBKEYS_LEN + HAETAE_SIG_LEN);
                    assert!(r == if qok { Ok(()) } else { Err(Error::QruovSignature) });
                }
            }
        }
        kani::cover!(r == Ok(()), "accept is reachable");
    }

    /// The exit codes are distinct, non-zero, and outside the syscall codes 10 and 11.
    #[kani::proof]
    fn error_codes_distinct_and_nonzero() {
        let all = [
            Error::ArgsLength, Error::WitnessEncoding, Error::LockLength,
            Error::PubkeyHash, Error::HaetaeSignature, Error::QruovSignature,
        ];
        let i: usize = kani::any();
        let j: usize = kani::any();
        kani::assume(i < 6 && j < 6);
        let (a, b) = (all[i].code(), all[j].code());
        assert!(a != 0 && a != 10 && a != 11);
        assert!((i == j) == (a == b));
    }
}

#[cfg(kani)]
mod lock_range_proofs {
    //! `lock_range`: where the lock bytes are inside the first witness.
    use crate::models;
    use agility_lock_core::{Error, LOCK_LEN, lock_range};
    use molecule::error::{VerificationError, VerificationResult};

    // The model's answer for the last call, so the checks do not run the model twice.
    static mut MODEL_OK: Option<bool> = None;

    // Kani counts the trait lifetime of Reader<'r> as one generic parameter.
    fn verify_stub<T>(s: &[u8], compatible: bool) -> VerificationResult<()> {
        assert!(!compatible);
        let ok = models::witness_args_verify(s);
        unsafe { MODEL_OK = Some(ok); }
        if ok { Ok(()) } else { Err(VerificationError::OffsetsNotMatch(String::new())) }
    }

    fn num(s: &[u8], at: usize) -> usize {
        u32::from_le_bytes([s[at], s[at + 1], s[at + 2], s[at + 3]]) as usize
    }

    /// The result of `lock_range` follows from the header alone:
    /// - Ok(start..end) only if molecule (model) accepts the witness, and then
    ///   start = offset0 + 4, end = offset1, end - start = LOCK_LEN, end <= len.
    /// - WitnessEncoding exactly when molecule rejects.
    /// - LockLength only when molecule accepts and the lock field is not
    ///   a LOCK_LEN-byte value.
    fn check(w: &[u8]) -> Result<core::ops::Range<usize>, Error> {
        unsafe { MODEL_OK = None; }
        let r = lock_range(w);
        let model_ok = unsafe { MODEL_OK };
        match r.clone() {
            Ok(range) => {
                assert!(model_ok == Some(true));
                assert!(range.start <= range.end && range.end <= w.len());
                assert!(range.end - range.start == LOCK_LEN);
                assert!(range.start == num(w, 4) + 4 && range.end == num(w, 8));
            }
            Err(Error::WitnessEncoding) => {
                assert!(model_ok == Some(false));
            }
            Err(Error::LockLength) => {
                assert!(model_ok == Some(true));
                assert!(num(w, 8) - num(w, 4) != LOCK_LEN + 4);
            }
            Err(_) => panic!("lock_range returned another error"),
        }
        r
    }

    /// Every witness of at most 40 bytes, all bytes symbolic (no lock fits: always an error).
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<ckb_gen_types::packed::WitnessArgsReader as molecule::prelude::Reader>::verify, verify_stub)]
    fn small_witness_any_bytes() {
        let len: usize = kani::any();
        kani::assume(len <= 40);
        let bytes: [u8; 40] = kani::any();
        let w = &bytes[..len];
        assert!(check(w).is_err());
    }

    /// Real-size witnesses of length 20 + LOCK_LEN + extra, for extra in a range.
    /// The 20-byte header (total size, 3 offsets, lock length) and the 8-byte tail
    /// are symbolic. The lock body is zero: neither lock_range nor molecule reads
    /// it, except where an offset points into it, which the symbolic offsets cover.
    fn full_size(extra_min: usize, extra_max: usize) {
        const BASE: usize = 20 + LOCK_LEN;
        const TAIL: usize = 8;
        let extra: usize = kani::any();
        kani::assume(extra >= extra_min && extra <= extra_max && extra_max <= TAIL);
        let mut w = vec![0u8; BASE + TAIL];
        let head: [u8; 20] = kani::any();
        w[..20].copy_from_slice(&head);
        let tail: [u8; TAIL] = kani::any();
        w[BASE..].copy_from_slice(&tail);
        w.truncate(BASE + extra);
        let r = check(&w);
        kani::cover!(r.is_ok(), "accept is reachable");
    }

    /// Length exactly 20 + LOCK_LEN: the lock field only.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<ckb_gen_types::packed::WitnessArgsReader as molecule::prelude::Reader>::verify, verify_stub)]
    fn full_size_lock_only() { full_size(0, 0); }

    /// Lengths 20 + LOCK_LEN + 1 to + 8: a lock field plus `input_type` and/or
    /// `output_type` fields, or a malformed tail.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<ckb_gen_types::packed::WitnessArgsReader as molecule::prelude::Reader>::verify, verify_stub)]
    fn full_size_with_tail() { full_size(1, 8); }

    /// Lengths near the real size but too short for a lock: always an error.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<ckb_gen_types::packed::WitnessArgsReader as molecule::prelude::Reader>::verify, verify_stub)]
    fn near_size_witness_too_short_rejected() {
        const BASE: usize = 20 + LOCK_LEN;
        let len: usize = kani::any();
        kani::assume(len >= BASE - 8 && len < BASE);
        let mut w = vec![0u8; BASE];
        let head: [u8; 24] = kani::any();
        w[..24].copy_from_slice(&head);
        w.truncate(len);
        assert!(check(&w).is_err());
    }
}

#[cfg(kani)]
mod sighash_proofs {
    //! `SighashAll`: the bytes fed to the hash. blake2b `update` is modeled as
    //! appending to a log, so the proof checks the exact byte stream.
    use agility_lock_core::SighashAll;

    const CAP: usize = 24;
    static mut LOG: [u8; CAP] = [0; CAP];
    static mut LEN: usize = 0;

    fn update_model(_h: &mut blake2b_ref::Blake2b, d: &[u8]) {
        for &x in d {
            unsafe {
                let n = LEN;
                assert!(n < CAP);
                LOG[n] = x;
                LEN = n + 1;
            }
        }
    }
    fn new_model(_tx: &[u8; 32]) -> SighashAll {
        // SAFETY: the stubbed update never reads the state; the value is forgotten, never dropped.
        unsafe { core::mem::MaybeUninit::<SighashAll>::zeroed().assume_init() }
    }
    fn take() -> ([u8; CAP], usize) {
        unsafe { let r = (LOG, LEN); LEN = 0; r }
    }

    /// `add_witness(w)` feeds `len(w) as u64 LE || w`.
    #[kani::proof]
    #[kani::unwind(20)]
    #[kani::stub(blake2b_ref::Blake2b::update, update_model)]
    #[kani::stub(agility_lock_core::SighashAll::new, new_model)]
    fn add_witness_format() {
        let bytes: [u8; 12] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 12);
        let mut h = SighashAll::new(&[0; 32]);
        h.add_witness(&bytes[..n]);
        let (log, len) = take();
        assert!(len == 8 + n);
        assert!(u64::from_le_bytes(log[..8].try_into().unwrap()) == n as u64);
        for i in 0..n { assert!(log[8 + i] == bytes[i]); }
        core::mem::forget(h);
    }

    /// `add_zeroed_witness(w, a..b)` feeds the same bytes as `add_witness` of a
    /// copy of `w` with `a..b` set to zero. Witness up to 8 bytes, any range.
    /// (The zero loop's chunking for real sizes is `zeroed_witness_real_size`.)
    #[kani::proof]
    #[kani::unwind(18)]
    #[kani::stub(blake2b_ref::Blake2b::update, update_model)]
    #[kani::stub(agility_lock_core::SighashAll::new, new_model)]
    fn zeroed_witness_equals_zeroed_copy() {
        let bytes: [u8; 8] = kani::any();
        let n: usize = kani::any();
        let a: usize = kani::any();
        let b: usize = kani::any();
        kani::assume(n <= 8 && a <= b && b <= n);
        let w = &bytes[..n];
        let mut h = SighashAll::new(&[0; 32]);
        h.add_zeroed_witness(w, a..b);
        let (first, n1) = take();
        let mut z = bytes;
        for i in a..b { z[i] = 0; }
        let mut h2 = SighashAll::new(&[0; 32]);
        h2.add_witness(&z[..n]);
        let (second, n2) = take();
        assert!(n1 == n2);
        for i in 0..n1 { assert!(first[i] == second[i]); }
        core::mem::forget(h);
        core::mem::forget(h2);
    }

    /// Real-size lock (29,484 bytes): the zero loop feeds exactly LOCK_LEN zero
    /// bytes in chunks of at most 256, between the witness prefix and suffix.
    #[kani::proof]
    #[kani::unwind(120)]
    #[kani::stub(blake2b_ref::Blake2b::update, chunk_model)]
    #[kani::stub(agility_lock_core::SighashAll::new, new_model)]
    fn zeroed_witness_real_size() {
        const LOCK: usize = agility_lock_core::LOCK_LEN;
        let w = vec![7u8; 20 + LOCK + 3];
        unsafe { W_START = w.as_ptr() as usize; W_END = W_START + w.len(); }
        let mut h = SighashAll::new(&[0; 32]);
        h.add_zeroed_witness(&w, 20..20 + LOCK);
        unsafe {
            assert!(CALLS >= 4);
            assert!(FROM_W == 20 + 3 && ZEROS == LOCK && PREFIX == 8);
            assert!(TOTAL == 8 + w.len());
        }
        core::mem::forget(h);
    }

    static mut W_START: usize = 0;
    static mut W_END: usize = 0;
    static mut CALLS: usize = 0;
    static mut TOTAL: usize = 0;
    static mut FROM_W: usize = 0;
    static mut ZEROS: usize = 0;
    static mut PREFIX: usize = 0;
    fn chunk_model(_h: &mut blake2b_ref::Blake2b, d: &[u8]) {
        unsafe {
            let p = d.as_ptr() as usize;
            CALLS += 1;
            TOTAL += d.len();
            if CALLS == 1 {
                // First update is the u64 length prefix.
                assert!(d.len() == 8 && u64::from_le_bytes(d.try_into().unwrap()) == (W_END - W_START) as u64);
                PREFIX = 8;
            } else if p >= W_START && p + d.len() <= W_END {
                FROM_W += d.len();
            } else {
                assert!(d.len() <= 256 && d.len() > 0);
                assert!(d[0] == 0 && d[d.len() - 1] == 0);
                ZEROS += d.len();
            }
        }
    }
}

#[cfg(kani)]
mod entry_proofs {
    //! `program_entry` (contracts/ckb-agility-lock/src/main.rs) over a model
    //! transaction. Syscalls are stubs; `lock_range` and `verify_lock` are
    //! replaced by models of their proven contracts above; hashing is a log.
    use agility_lock_core::{Error, SighashAll};
    use ckb_std::ckb_constants::Source;
    use ckb_std::ckb_types::packed::Script;
    use ckb_std::ckb_types::prelude::*;
    use ckb_std::error::SysError;

    // Bounds: 1..=2 group inputs, up to 4 inputs, up to 6 witnesses.
    const MAX_INPUTS: usize = 4;
    const MAX_WIT: usize = 6;

    // Model transaction.
    static mut ARGS_LEN: usize = 32;
    static mut GROUP: [usize; 2] = [0; 2]; // input indices of the group
    static mut N_GROUP: usize = 1;
    static mut N_INPUTS: usize = 1;
    static mut N_WIT: usize = 1;
    // Fault injection: which call fails, and how.
    static mut FAIL_SCRIPT: bool = false;
    static mut FAIL_TXHASH: bool = false;
    static mut FAIL_WIT_AT: usize = usize::MAX; // a witness syscall error at this call number
    static mut WIT_CALLS: usize = 0;
    static mut FIRST_OK: bool = true; // lock_range model answer
    // Observations.
    static mut HASHED: [usize; 8] = [usize::MAX; 8]; // witness tags fed to the hasher
    static mut N_HASHED: usize = 0;
    static mut ZEROED_FIRST: bool = false;
    static mut VERIFY_CALLED: bool = false;
    static mut VERIFY_ARGS_LEN: usize = 0;
    static mut VERIFY_OK: bool = false;

    // A model witness is 1 byte: its input index (its tag).
    fn wit(tag: usize) -> Vec<u8> { vec![tag as u8] }

    fn load_script_stub() -> Result<Script, SysError> {
        if unsafe { FAIL_SCRIPT } { return Err(SysError::Encoding); }
        // The ckb-types builder runs with one concrete length per proof: two
        // possible lengths in one proof do not fit in 16 GB.
        Ok(Script::new_builder().args(vec![0u8; unsafe { ARGS_LEN }].pack()).build())
    }
    fn load_tx_hash_stub() -> Result<[u8; 32], SysError> {
        if unsafe { FAIL_TXHASH } { Err(SysError::ItemMissing) } else { Ok([0u8; 32]) }
    }
    fn load_witness_stub(index: usize, source: Source) -> Result<Vec<u8>, SysError> {
        unsafe {
            let call = WIT_CALLS;
            WIT_CALLS = call + 1;
            if call == FAIL_WIT_AT { return Err(SysError::ItemMissing); }
            match source {
                Source::GroupInput if index < N_GROUP => {
                    let input = GROUP[index];
                    if input < N_WIT { Ok(wit(input)) } else { Err(SysError::IndexOutOfBound) }
                }
                Source::Input if index < N_WIT => Ok(wit(index)),
                Source::GroupInput | Source::Input => Err(SysError::IndexOutOfBound),
                _ => panic!("the lock reads only group input and input witnesses"),
            }
        }
    }
    fn load_input_since_stub(index: usize, source: Source) -> Result<u64, SysError> {
        assert!(source == Source::Input);
        if index < unsafe { N_INPUTS } { Ok(0) } else { Err(SysError::IndexOutOfBound) }
    }
    fn lock_range_model(w: &[u8]) -> Result<core::ops::Range<usize>, Error> {
        assert!(w.len() == 1);
        if unsafe { FIRST_OK } { Ok(0..1) } else { Err(Error::WitnessEncoding) }
    }
    fn verify_lock_model(args: &[u8], lock: &[u8], _m: &[u8; 32]) -> Result<(), Error> {
        assert!(lock.len() == 1);
        let ok: bool = kani::any();
        unsafe { VERIFY_CALLED = true; VERIFY_ARGS_LEN = args.len(); VERIFY_OK = ok; }
        if args.len() != 32 { return Err(Error::ArgsLength); }
        if ok { Ok(()) } else { Err(Error::HaetaeSignature) }
    }
    fn record(w: &[u8]) {
        unsafe { let i = N_HASHED; if i < 8 { HASHED[i] = w[0] as usize; } N_HASHED = i + 1; }
    }
    fn add_witness_stub(_s: &mut SighashAll, w: &[u8]) { record(w) }
    fn add_zeroed_stub(_s: &mut SighashAll, w: &[u8], z: core::ops::Range<usize>) {
        assert!(z == (0..1));
        unsafe { if N_HASHED == 0 { ZEROED_FIRST = true; } }
        record(w)
    }
    fn finish_stub(s: SighashAll) -> [u8; 32] { core::mem::forget(s); [0u8; 32] }
    fn new_stub(_h: &[u8; 32]) -> SighashAll {
        // SAFETY: the stubbed add/finish never read the state; finish forgets it.
        unsafe { core::mem::MaybeUninit::<SighashAll>::zeroed().assume_init() }
    }

    fn setup(args_len: usize) {
        let g: usize = kani::any();
        let n: usize = kani::any();
        let w: usize = kani::any();
        kani::assume(g >= 1 && g <= 2 && n >= g && n <= MAX_INPUTS && w <= MAX_WIT);
        let g0: usize = kani::any();
        let g1: usize = kani::any();
        kani::assume(g0 < n && g1 < n && (g == 1 || g0 < g1));
        unsafe {
            N_GROUP = g; N_INPUTS = n; N_WIT = w; GROUP = [g0, g1]; ARGS_LEN = args_len;
            FAIL_SCRIPT = kani::any(); FAIL_TXHASH = kani::any();
            FAIL_WIT_AT = kani::any(); FIRST_OK = kani::any();
        }
    }

    /// Exit code 0 only if: no syscall failed, the first group witness exists and
    /// parses, args are 32 bytes, verify_lock accepted, and the hash was fed
    /// exactly: the first group witness (zeroed lock), the other group witnesses
    /// in order, then every input witness from index N_INPUTS on.
    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::stub(ckb_std::high_level::load_script, load_script_stub)]
    #[kani::stub(ckb_std::high_level::load_tx_hash, load_tx_hash_stub)]
    #[kani::stub(ckb_std::high_level::load_witness, load_witness_stub)]
    #[kani::stub(ckb_std::high_level::load_input_since, load_input_since_stub)]
    #[kani::stub(agility_lock_core::lock_range, lock_range_model)]
    #[kani::stub(agility_lock_core::verify_lock, verify_lock_model)]
    #[kani::stub(agility_lock_core::SighashAll::new, new_stub)]
    #[kani::stub(agility_lock_core::SighashAll::add_witness, add_witness_stub)]
    #[kani::stub(agility_lock_core::SighashAll::add_zeroed_witness, add_zeroed_stub)]
    #[kani::stub(agility_lock_core::SighashAll::finish, finish_stub)]
    fn entry_accepts_only_with_exact_sighash() {
        setup(32);
        let code = ckb_agility_lock::program_entry();
        unsafe {
            if code == 0 {
                assert!(!FAIL_SCRIPT && !FAIL_TXHASH && FIRST_OK && FAIL_WIT_AT >= WIT_CALLS);
                assert!(VERIFY_CALLED && VERIFY_ARGS_LEN == 32 && VERIFY_OK);
                assert!(ZEROED_FIRST);
                // Group witnesses that exist, in group order, stop at the first missing one.
                let mut k = 0;
                while k < N_GROUP && GROUP[k] < N_WIT { k += 1; }
                let extra = if N_WIT > N_INPUTS { N_WIT - N_INPUTS } else { 0 };
                assert!(N_HASHED == k + extra);
                for i in 0..k { assert!(HASHED[i] == GROUP[i]); }
                for j in 0..extra { assert!(HASHED[k + j] == N_INPUTS + j); }
            }
        }
        kani::cover!(code == 0, "accept is reachable");
        kani::cover!(code == 0 && unsafe { N_GROUP == 2 && N_WIT > N_INPUTS }, "accept, 2 group inputs, extra witnesses");
    }

    /// Every rejection uses a documented exit code, and each failure maps to its code.
    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::stub(ckb_std::high_level::load_script, load_script_stub)]
    #[kani::stub(ckb_std::high_level::load_tx_hash, load_tx_hash_stub)]
    #[kani::stub(ckb_std::high_level::load_witness, load_witness_stub)]
    #[kani::stub(ckb_std::high_level::load_input_since, load_input_since_stub)]
    #[kani::stub(agility_lock_core::lock_range, lock_range_model)]
    #[kani::stub(agility_lock_core::verify_lock, verify_lock_model)]
    #[kani::stub(agility_lock_core::SighashAll::new, new_stub)]
    #[kani::stub(agility_lock_core::SighashAll::add_witness, add_witness_stub)]
    #[kani::stub(agility_lock_core::SighashAll::add_zeroed_witness, add_zeroed_stub)]
    #[kani::stub(agility_lock_core::SighashAll::finish, finish_stub)]
    fn entry_exit_codes() {
        setup(32);
        let code = ckb_agility_lock::program_entry();
        let first_missing = unsafe { GROUP[0] >= N_WIT };
        unsafe {
            if FAIL_SCRIPT || FAIL_TXHASH { assert!(code == 10); }
            else if FAIL_WIT_AT == 0 { assert!(code == 10); }
            else if first_missing { assert!(code == 11); }
            else if !FIRST_OK { assert!(code == 21); }
        }
        assert!(code == 0 || code == 10 || code == 11 || code == 21 || code == 24);
        kani::cover!(code == 10, "syscall error");
        kani::cover!(code == 11, "no witness");
        kani::cover!(code == 21, "bad witness encoding");
        kani::cover!(code == 24, "signature rejected");
    }

    /// The script args reach verify_lock unchanged: 20-byte args are rejected
    /// with exit code 20 (verify_lock_exact_decision covers every length up to 64).
    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::stub(ckb_std::high_level::load_script, load_script_stub)]
    #[kani::stub(ckb_std::high_level::load_tx_hash, load_tx_hash_stub)]
    #[kani::stub(ckb_std::high_level::load_witness, load_witness_stub)]
    #[kani::stub(ckb_std::high_level::load_input_since, load_input_since_stub)]
    #[kani::stub(agility_lock_core::lock_range, lock_range_model)]
    #[kani::stub(agility_lock_core::verify_lock, verify_lock_model)]
    #[kani::stub(agility_lock_core::SighashAll::new, new_stub)]
    #[kani::stub(agility_lock_core::SighashAll::add_witness, add_witness_stub)]
    #[kani::stub(agility_lock_core::SighashAll::add_zeroed_witness, add_zeroed_stub)]
    #[kani::stub(agility_lock_core::SighashAll::finish, finish_stub)]
    fn entry_passes_args_unchanged() {
        setup(20);
        let code = ckb_agility_lock::program_entry();
        unsafe {
            if VERIFY_CALLED { assert!(VERIFY_ARGS_LEN == 20 && code == 20); }
        }
        kani::cover!(code == 20, "bad args length reaches verify_lock");
    }
}
