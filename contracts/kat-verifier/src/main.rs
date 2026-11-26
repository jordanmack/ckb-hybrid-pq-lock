#![cfg_attr(not(any(feature = "library", test)), no_std)]
#![cfg_attr(not(test), no_main)]

//! TEST ONLY. Never deploy. Lets the test suite run the RISC-V build of
//! agility-crypto on official KAT vectors inside CKB-VM.
//!
//! Witness 0 of the group (raw bytes):
//! `scheme (1: 1 = HAETAE-5, 2 = QR-UOV) || ctx_len (1) || ctx || msg_len (u32 LE) || msg || pk || sig`.
//! Exit 0 when the signature verifies, 1 when it does not, 2 for bad input.

#[cfg(any(feature = "library", test))]
extern crate alloc;

#[cfg(not(any(feature = "library", test)))]
ckb_std::entry!(program_entry);
#[cfg(not(any(feature = "library", test)))]
ckb_std::default_alloc!(16384, 1258306, 64);

use agility_crypto::*;
use ckb_std::ckb_constants::Source;
use ckb_std::high_level::load_witness;

pub fn program_entry() -> i8 {
    let Ok(w) = load_witness(0, Source::GroupInput) else {
        return 2;
    };
    match parse_and_verify(&w) {
        Some(true) => 0,
        Some(false) => 1,
        None => 2,
    }
}

fn parse_and_verify(w: &[u8]) -> Option<bool> {
    let scheme = *w.first()?;
    let ctx_len = *w.get(1)? as usize;
    let ctx = w.get(2..2 + ctx_len)?;
    let mut p = 2 + ctx_len;
    let msg_len = u32::from_le_bytes(w.get(p..p + 4)?.try_into().ok()?) as usize;
    p += 4;
    let msg = w.get(p..p + msg_len)?;
    p += msg_len;
    let rest = w.get(p..)?;
    match scheme {
        1 if rest.len() == HAETAE_PK_LEN + HAETAE_SIG_LEN => Some(haetae_verify_with_context(
            &rest[..HAETAE_PK_LEN],
            msg,
            ctx,
            &rest[HAETAE_PK_LEN..],
        )),
        2 if ctx_len == 0 && rest.len() == QRUOV_PK_LEN + QRUOV_SIG_LEN => Some(qruov_verify(
            &rest[..QRUOV_PK_LEN],
            msg,
            &rest[QRUOV_PK_LEN..],
        )),
        _ => None,
    }
}
