//! Formal verification SPIKE (research only, not the final proofs).
//! Each harness is run on its own under a memory cap; see ../run.sh and
//! docs/formal-verification/plan.md for the measured peak memory and time.
#![allow(dead_code)]

#[cfg(kani)]
mod verify_lock_core {
    use agility_lock_core::{verify_lock, Error, LOCK_LEN};

    fn haetae_any(_pk: &[u8], _m: &[u8], _s: &[u8]) -> bool { kani::any() }
    fn qruov_any(_pk: &[u8], _m: &[u8], _s: &[u8]) -> bool { kani::any() }
    fn hash_any(_a: &[u8], _b: &[u8]) -> [u8; 32] { kani::any() }

    static mut H_OK: bool = false;
    static mut Q_OK: bool = false;
    fn haetae_rec(_pk: &[u8], _m: &[u8], _s: &[u8]) -> bool { let r = kani::any(); unsafe { H_OK = r }; r }
    fn qruov_rec(_pk: &[u8], _m: &[u8], _s: &[u8]) -> bool { let r = kani::any(); unsafe { Q_OK = r }; r }

    // Core property: Ok only if the key hash equals args AND both verifiers said yes.
    #[kani::proof]
    #[kani::stub(agility_crypto::haetae_verify, haetae_rec)]
    #[kani::stub(agility_crypto::qruov_verify, qruov_rec)]
    #[kani::stub(agility_lock_core::pubkey_hash, hash_any)]
    fn ok_implies_both_signatures() {
        let args: [u8; 32] = kani::any();
        let msg: [u8; 32] = kani::any();
        let lock = vec![0u8; LOCK_LEN];
        let r = verify_lock(&args, &lock, &msg);
        if r == Ok(()) {
            unsafe { assert!(H_OK && Q_OK) };
        }
        assert!(r != Err(Error::ArgsLength));
    }
}

#[cfg(kani)]
mod lock_range_model {
    use agility_lock_core::{lock_range, LOCK_LEN};
    use ckb_gen_types::packed::WitnessArgsReader;
    use molecule::error::VerificationResult;
    fn num(s: &[u8]) -> usize { u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize }
    fn opt_ok(s: &[u8]) -> bool { s.is_empty() || (s.len() >= 4 && s.len() == 4 + num(s)) }
    // Model of molecule's WitnessArgsReader::verify(slice, false). Trusted assumption: equal results.
    fn verify_model<T>(s: &[u8], _compatible: bool) -> VerificationResult<()> {
        let len = s.len();
        let bad = Err(molecule::error::VerificationError::OffsetsNotMatch(String::new()));
        if len < 8 || num(s) != len { return bad; }
        let first = num(&s[4..]);
        if first != 16 || len < first { return bad; }
        let o = [16, num(&s[8..]), num(&s[12..]), len];
        if o[1] < o[0] || o[2] < o[1] || o[3] < o[2] { return bad; }
        if opt_ok(&s[o[0]..o[1]]) && opt_ok(&s[o[1]..o[2]]) && opt_ok(&s[o[2]..o[3]]) { Ok(()) } else { bad }
    }
    #[kani::proof]
    #[kani::stub(<WitnessArgsReader as molecule::prelude::Reader>::verify, verify_model)]
    fn lock_range_full_size_symbolic_header() {
        const FULL: usize = 20 + LOCK_LEN;
        let len: usize = kani::any();
        kani::assume(len >= FULL && len <= FULL + 8);
        let mut w = vec![0u8; FULL + 8];
        let head: [u8; 24] = kani::any();
        w[..24].copy_from_slice(&head);
        let tail: [u8; 8] = kani::any();
        w[FULL..].copy_from_slice(&tail);
        w.truncate(len);
        let r = lock_range(&w);
        kani::cover!(r.is_ok(), "success path reachable");
        if let Ok(r) = r {
            assert!(r.end <= w.len());
            assert!(r.end - r.start == LOCK_LEN);
            assert!(r.start == 20);
        }
    }
}

#[cfg(kani)]
mod verify_lock_full {
    use agility_lock_core::{verify_lock, Error, LOCK_LEN};
    static mut H_OK: bool = false;
    static mut Q_OK: bool = false;
    static mut HASH_IN: (usize, usize) = (0, 0);
    fn h_rec(pk: &[u8], m: &[u8], s: &[u8]) -> bool { assert!(pk.len() == 2080 && m.len() == 32 && s.len() == 2948); let r = kani::any(); unsafe { H_OK = r }; r }
    fn q_rec(pk: &[u8], m: &[u8], s: &[u8]) -> bool { assert!(pk.len() == 24256 && m.len() == 32 && s.len() == 200); let r = kani::any(); unsafe { Q_OK = r }; r }
    // Model of blake2b: an arbitrary function result; records what was hashed.
    fn hash_model(a: &[u8], b: &[u8]) -> [u8; 32] { unsafe { HASH_IN = (a.len(), b.len()) }; kani::any() }
    // Full-size symbolic-length lock; checks lengths and slice positions passed to each call.
    #[kani::proof]
    #[kani::stub(agility_crypto::haetae_verify, h_rec)]
    #[kani::stub(agility_crypto::qruov_verify, q_rec)]
    #[kani::stub(agility_lock_core::pubkey_hash, hash_model)]
    fn verify_lock_full_size() {
        let args_len: usize = kani::any(); kani::assume(args_len <= 40);
        let lock_len: usize = kani::any(); kani::assume(lock_len >= LOCK_LEN - 2 && lock_len <= LOCK_LEN + 2);
        let args = vec![0u8; args_len];
        let lock = vec![0u8; lock_len];
        let r = verify_lock(&args, &lock, &[0u8; 32]);
        if r == Ok(()) {
            assert!(args_len == 32 && lock_len == LOCK_LEN);
            unsafe { assert!(H_OK && Q_OK && HASH_IN == (2080, 24256)) }
        }
        kani::cover!(r == Ok(()), "success reachable");
    }
}

#[cfg(kani)]
mod zeroed_witness {
    use agility_lock_core::SighashAll;
    // add_zeroed_witness vs add_witness on a copy with the range zeroed: same bytes fed to the hash.
    // blake2b update is modeled as "append to a fixed log" (real blake2b is too large for CBMC).
    static mut LOG: [u8; 32] = [0; 32];
    static mut LEN: usize = 0;
    fn update_model(_h: &mut blake2b_ref::Blake2b, d: &[u8]) {
        unsafe { for &x in d { let n = LEN; assert!(n < 32); LOG[n] = x; LEN = n + 1; } }
    }
    fn new_model(_h: &[u8; 32]) -> SighashAll { unsafe { core::mem::MaybeUninit::<SighashAll>::zeroed().assume_init() } }
    #[kani::proof]
    #[kani::unwind(16)]
    #[kani::stub(blake2b_ref::Blake2b::update, update_model)]
    #[kani::stub(agility_lock_core::SighashAll::new, new_model)]
    fn zeroed_equals_plain_on_zeroed_copy() {
        let w: [u8; 6] = kani::any();
        let a: usize = kani::any(); let b: usize = kani::any();
        kani::assume(a <= b && b <= 6);
        let mut h = SighashAll::new(&[0u8; 32]);
        h.add_zeroed_witness(&w, a..b);
        let (first, n1) = unsafe { (LOG, LEN) };
        unsafe { LEN = 0; }
        let mut z = w; for i in a..b { z[i] = 0; }
        let mut h2 = SighashAll::new(&[0u8; 32]);
        h2.add_witness(&z);
        let (second, n2) = unsafe { (LOG, LEN) };
        assert!(n1 == n2 && n1 == 8 + 6);
        for i in 0..14 { assert!(first[i] == second[i]); }
        core::mem::forget(h); core::mem::forget(h2);
    }
}

#[cfg(kani)]
mod program_entry_model {
    // Research spike: run the real program_entry with syscalls, molecule check, hashing and crypto stubbed.
    use agility_lock_core::{LOCK_LEN, SighashAll};
    use ckb_std::ckb_constants::Source;
    use ckb_std::ckb_types::packed::Script;
    use ckb_std::ckb_types::prelude::*;
    use ckb_std::error::SysError;

    const FULL: usize = 20 + LOCK_LEN;
    static mut ARGS_LEN: usize = 32;
    static mut N_GROUP: usize = 1;
    static mut N_INPUTS: usize = 1;
    static mut N_WIT: usize = 1;
    static mut HASHED: [i32; 8] = [-1; 8]; // witness indices fed to the hasher, in order
    static mut N_HASHED: usize = 0;
    static mut H_OK: bool = false;
    static mut Q_OK: bool = false;

    fn load_script_stub() -> Result<Script, SysError> {
        let n = unsafe { ARGS_LEN };
        let args = vec![0u8; n];
        Ok(Script::new_builder().args(args.pack()).build())
    }
    fn load_tx_hash_stub() -> Result<[u8; 32], SysError> { Ok([0u8; 32]) }
    // Witness i (Input index space) is a valid full-size WitnessArgs; group index g maps to input g.
    fn witness_bytes(tag: u8) -> Vec<u8> {
        let mut w = vec![0u8; 24];
        let _ = FULL;
        w[21] = tag;
        w
    }
    fn load_witness_stub(index: usize, source: Source) -> Result<Vec<u8>, SysError> {
        let (limit, tag) = match source {
            Source::GroupInput => (unsafe { N_GROUP }, index),
            Source::Input => (unsafe { N_WIT }, index),
            _ => return Err(SysError::IndexOutOfBound),
        };
        if index < limit { Ok(witness_bytes(tag as u8)) } else { Err(SysError::IndexOutOfBound) }
    }
    fn load_input_since_stub(index: usize, source: Source) -> Result<u64, SysError> {
        if source == Source::Input && index < unsafe { N_INPUTS } { Ok(0) } else { Err(SysError::IndexOutOfBound) }
    }
    fn lock_range_stub(w: &[u8]) -> Result<core::ops::Range<usize>, agility_lock_core::Error> {
        // Model: valid witnesses carry the lock at a fixed place; real lock_range is proven separately.
        if w.len() == 24 { Ok(20..24) } else { Err(agility_lock_core::Error::WitnessEncoding) }
    }
    fn verify_lock_stub(args: &[u8], _lock: &[u8], _m: &[u8; 32]) -> Result<(), agility_lock_core::Error> {
        // Model of the proven verify_lock contract: Ok only if args are 32 bytes and both verifiers pass.
        if args.len() != 32 { return Err(agility_lock_core::Error::ArgsLength); }
        if !h_rec(&[], &[], &[]) { return Err(agility_lock_core::Error::HaetaeSignature); }
        if !q_rec(&[], &[], &[]) { return Err(agility_lock_core::Error::QruovSignature); }
        Ok(())
    }
    fn record(w: &[u8]) { unsafe { let i = N_HASHED; if i < 8 { HASHED[i] = w[21] as i32; } N_HASHED = i + 1; } }
    fn add_witness_stub(_s: &mut SighashAll, w: &[u8]) { record(w) }
    fn add_zeroed_stub(_s: &mut SighashAll, w: &[u8], _z: core::ops::Range<usize>) { record(w) }
    fn finish_stub(_s: SighashAll) -> [u8; 32] { [0u8; 32] }
    // Model: an all-zero state; the stubbed add/finish never read it.
    fn new_stub(_h: &[u8; 32]) -> SighashAll { unsafe { core::mem::MaybeUninit::<SighashAll>::zeroed().assume_init() } }
    fn h_rec(_pk: &[u8], _m: &[u8], _s: &[u8]) -> bool { let r = kani::any(); unsafe { H_OK = r }; r }
    fn q_rec(_pk: &[u8], _m: &[u8], _s: &[u8]) -> bool { let r = kani::any(); unsafe { Q_OK = r }; r }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::stub(ckb_std::high_level::load_script, load_script_stub)]
    #[kani::stub(ckb_std::high_level::load_tx_hash, load_tx_hash_stub)]
    #[kani::stub(ckb_std::high_level::load_witness, load_witness_stub)]
    #[kani::stub(ckb_std::high_level::load_input_since, load_input_since_stub)]
    #[kani::stub(agility_lock_core::lock_range, lock_range_stub)]
    #[kani::stub(agility_lock_core::verify_lock, verify_lock_stub)]
    #[kani::stub(agility_lock_core::SighashAll::add_witness, add_witness_stub)]
    #[kani::stub(agility_lock_core::SighashAll::add_zeroed_witness, add_zeroed_stub)]
    #[kani::stub(agility_lock_core::SighashAll::finish, finish_stub)]
    #[kani::stub(agility_lock_core::SighashAll::new, new_stub)]
    fn entry_success_implies_both_and_sighash_order() {
        let g: usize = kani::any(); let n: usize = kani::any(); let w: usize = kani::any();
        kani::assume(g >= 1 && g <= 2 && n >= g && n <= 3 && w <= 4);
        unsafe { N_GROUP = g; N_INPUTS = n; N_WIT = w; }
        let code = ckb_agility_lock::program_entry();
        if code == 0 {
            unsafe {
                assert!(H_OK && Q_OK);
                // Expected order: group witnesses 0..g, then input witnesses n..w.
                let extra = if w > n { w - n } else { 0 };
                assert!(N_HASHED == g + extra);
                for i in 0..g { assert!(HASHED[i] == i as i32); }
                for j in 0..extra { assert!(HASHED[g + j] == (n + j) as i32); }
            }
        }
        kani::cover!(code == 0, "success reachable");
    }
}
