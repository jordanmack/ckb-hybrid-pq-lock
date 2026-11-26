//! Shared logic of the ckb-agility hybrid lock.
//!
//! The lock unlocks only when a HAETAE-5 signature AND a QR-UOV 1q127L3
//! (SHAKE) signature both verify over the same 32-byte sighash-all message.
//!
//! - Lock args: `blake2b_256(haetae_pk || qruov_pk)` (32 bytes, `ckb-default-hash`).
//! - `WitnessArgs.lock` of the first witness in the script group:
//!   `haetae_pk || qruov_pk || haetae_sig || qruov_sig`, fixed length [`LOCK_LEN`].
//! - Message: the `secp256k1_blake160_sighash_all` algorithm, with the lock
//!   field zero-filled to [`LOCK_LEN`] bytes while hashing.
#![no_std]

#[cfg(feature = "signer")]
extern crate std;

#[cfg(feature = "signer")]
pub mod signer;

use agility_crypto::{
    HAETAE_PK_LEN, HAETAE_SIG_LEN, QRUOV_PK_LEN, QRUOV_SIG_LEN, haetae_verify, qruov_verify,
};
use blake2b_ref::{Blake2b, Blake2bBuilder};
use ckb_gen_types::packed::WitnessArgsReader;
use ckb_gen_types::prelude::*;
use core::ops::Range;

pub use agility_crypto;

pub const ARGS_LEN: usize = 32;
pub const PUBKEYS_LEN: usize = HAETAE_PK_LEN + QRUOV_PK_LEN;
pub const LOCK_LEN: usize = PUBKEYS_LEN + HAETAE_SIG_LEN + QRUOV_SIG_LEN;

const HAETAE_PK: Range<usize> = 0..HAETAE_PK_LEN;
const QRUOV_PK: Range<usize> = HAETAE_PK_LEN..PUBKEYS_LEN;
const HAETAE_SIG: Range<usize> = PUBKEYS_LEN..PUBKEYS_LEN + HAETAE_SIG_LEN;
const QRUOV_SIG: Range<usize> = PUBKEYS_LEN + HAETAE_SIG_LEN..LOCK_LEN;

/// Failure reasons. The lock exits with `code()`, so each check is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Lock args are not 32 bytes.
    ArgsLength,
    /// The first group witness is not valid `WitnessArgs` molecule data.
    WitnessEncoding,
    /// `WitnessArgs.lock` is missing or not [`LOCK_LEN`] bytes.
    LockLength,
    /// The public keys in the witness do not hash to the lock args.
    PubkeyHash,
    /// The HAETAE-5 signature is invalid.
    HaetaeSignature,
    /// The QR-UOV signature is invalid.
    QruovSignature,
}

impl Error {
    pub fn code(self) -> i8 {
        match self {
            Error::ArgsLength => 20,
            Error::WitnessEncoding => 21,
            Error::LockLength => 22,
            Error::PubkeyHash => 23,
            Error::HaetaeSignature => 24,
            Error::QruovSignature => 25,
        }
    }
}

pub fn new_blake2b() -> Blake2b {
    Blake2bBuilder::new(32)
        .personal(b"ckb-default-hash")
        .build()
}

/// The 32-byte lock args for a pair of public keys.
pub fn pubkey_hash(haetae_pk: &[u8], qruov_pk: &[u8]) -> [u8; 32] {
    let mut h = new_blake2b();
    h.update(haetae_pk);
    h.update(qruov_pk);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// Incremental sighash-all message, identical to `secp256k1_blake160_sighash_all`:
/// `tx_hash`, then each witness as `len (u64 LE) || bytes`.
pub struct SighashAll(Blake2b);

impl SighashAll {
    pub fn new(tx_hash: &[u8; 32]) -> Self {
        let mut h = new_blake2b();
        h.update(tx_hash);
        SighashAll(h)
    }

    pub fn add_witness(&mut self, witness: &[u8]) {
        self.0.update(&(witness.len() as u64).to_le_bytes());
        self.0.update(witness);
    }

    /// Hash a witness as if the bytes in `zeroed` were all zero.
    pub fn add_zeroed_witness(&mut self, witness: &[u8], zeroed: Range<usize>) {
        const ZEROS: [u8; 256] = [0u8; 256];
        self.0.update(&(witness.len() as u64).to_le_bytes());
        self.0.update(&witness[..zeroed.start]);
        let mut left = zeroed.end - zeroed.start;
        while left > 0 {
            let n = left.min(ZEROS.len());
            self.0.update(&ZEROS[..n]);
            left -= n;
        }
        self.0.update(&witness[zeroed.end..]);
    }

    pub fn finish(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.0.finalize(&mut out);
        out
    }
}

/// Byte range of the `WitnessArgs.lock` payload inside a serialized witness.
pub fn lock_range(witness: &[u8]) -> Result<Range<usize>, Error> {
    let reader = WitnessArgsReader::from_slice(witness).map_err(|_| Error::WitnessEncoding)?;
    let lock = reader.lock().to_opt().ok_or(Error::LockLength)?;
    let raw = lock.raw_data();
    if raw.len() != LOCK_LEN {
        return Err(Error::LockLength);
    }
    let start = raw.as_ptr() as usize - witness.as_ptr() as usize;
    Ok(start..start + raw.len())
}

/// Check both signatures in `lock` over `message` against the 32-byte `args`.
pub fn verify_lock(args: &[u8], lock: &[u8], message: &[u8; 32]) -> Result<(), Error> {
    if args.len() != ARGS_LEN {
        return Err(Error::ArgsLength);
    }
    if lock.len() != LOCK_LEN {
        return Err(Error::LockLength);
    }
    let haetae_pk = &lock[HAETAE_PK];
    let qruov_pk = &lock[QRUOV_PK];
    if pubkey_hash(haetae_pk, qruov_pk) != args {
        return Err(Error::PubkeyHash);
    }
    if !haetae_verify(haetae_pk, message, &lock[HAETAE_SIG]) {
        return Err(Error::HaetaeSignature);
    }
    if !qruov_verify(qruov_pk, message, &lock[QRUOV_SIG]) {
        return Err(Error::QruovSignature);
    }
    Ok(())
}
