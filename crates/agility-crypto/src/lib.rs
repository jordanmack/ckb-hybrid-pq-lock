//! HAETAE-5 and QR-UOV 1q127L3 (SHAKE PRG) over the official C reference code.
//!
//! Verification works in `no_std` (CKB-VM). Key generation and signing need
//! caller-supplied randomness; the CKB lock only verifies.
#![no_std]

pub const HAETAE_PK_LEN: usize = 2080;
pub const HAETAE_SK_LEN: usize = 2752;
pub const HAETAE_SIG_LEN: usize = 2948;
pub const QRUOV_PK_LEN: usize = 24256;
pub const QRUOV_SK_LEN: usize = 32;
pub const QRUOV_SIG_LEN: usize = 200;

mod ffi {
    unsafe extern "C" {
        pub fn agility_haetae_keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> i32;
        pub fn agility_haetae_sign(
            sig: *mut u8,
            siglen: *mut usize,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            rnd: *const u8,
            sk: *const u8,
        ) -> i32;
        pub fn agility_haetae_verify(
            sig: *const u8,
            siglen: usize,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            pk: *const u8,
        ) -> i32;
        pub fn agility_qruov_keypair(pk: *mut u8, sk: *mut u8, seed_sk: *const u8) -> i32;
        pub fn agility_qruov_sign(
            sig: *mut u8,
            m: *const u8,
            mlen: usize,
            sk: *const u8,
            seed_y: *const u8,
            seed_r: *const u8,
            seed_sol: *const u8,
        ) -> i32;
        pub fn agility_qruov_verify(
            sig: *const u8,
            siglen: usize,
            m: *const u8,
            mlen: usize,
            pk: *const u8,
        ) -> i32;
        pub fn agility_haetae_pk_len() -> usize;
        pub fn agility_haetae_sk_len() -> usize;
        pub fn agility_haetae_sig_len() -> usize;
        pub fn agility_qruov_pk_len() -> usize;
        pub fn agility_qruov_sk_len() -> usize;
        pub fn agility_qruov_sig_len() -> usize;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    KeyGen,
    Sign,
}

/// Verify a HAETAE-5 signature with the empty context string (used by the lock).
pub fn haetae_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    haetae_verify_with_context(pk, msg, &[], sig)
}

/// Verify a HAETAE-5 signature with a context string of at most 255 bytes.
pub fn haetae_verify_with_context(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if pk.len() != HAETAE_PK_LEN || sig.len() != HAETAE_SIG_LEN || ctx.len() > 255 {
        return false;
    }
    unsafe {
        ffi::agility_haetae_verify(
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
            ctx.as_ptr(),
            ctx.len(),
            pk.as_ptr(),
        ) == 0
    }
}

/// Verify a QR-UOV 1q127L3 (SHAKE) signature.
pub fn qruov_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != QRUOV_PK_LEN || sig.len() != QRUOV_SIG_LEN {
        return false;
    }
    unsafe {
        ffi::agility_qruov_verify(
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
            pk.as_ptr(),
        ) == 0
    }
}

/// Derive a HAETAE-5 key pair from a 32-byte seed.
pub fn haetae_keypair(
    seed: &[u8; 32],
    pk: &mut [u8; HAETAE_PK_LEN],
    sk: &mut [u8; HAETAE_SK_LEN],
) -> Result<(), Error> {
    let rc =
        unsafe { ffi::agility_haetae_keypair(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if rc == 0 { Ok(()) } else { Err(Error::KeyGen) }
}

/// Sign with HAETAE-5 and the empty context string. `rnd` must be fresh
/// randomness for each signature.
pub fn haetae_sign(
    sk: &[u8; HAETAE_SK_LEN],
    msg: &[u8],
    rnd: &[u8; 32],
    sig: &mut [u8; HAETAE_SIG_LEN],
) -> Result<(), Error> {
    haetae_sign_with_context(sk, msg, &[], rnd, sig)
}

/// Sign with HAETAE-5 and a context string of at most 255 bytes.
pub fn haetae_sign_with_context(
    sk: &[u8; HAETAE_SK_LEN],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
    sig: &mut [u8; HAETAE_SIG_LEN],
) -> Result<(), Error> {
    if ctx.len() > 255 {
        return Err(Error::Length);
    }
    let mut len = 0usize;
    let rc = unsafe {
        ffi::agility_haetae_sign(
            sig.as_mut_ptr(),
            &mut len,
            msg.as_ptr(),
            msg.len(),
            ctx.as_ptr(),
            ctx.len(),
            rnd.as_ptr(),
            sk.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(Error::Sign);
    }
    if len != HAETAE_SIG_LEN {
        return Err(Error::Length);
    }
    Ok(())
}

/// Derive a QR-UOV key pair. The secret key is the 32-byte seed itself.
pub fn qruov_keypair(
    seed_sk: &[u8; 32],
    pk: &mut [u8; QRUOV_PK_LEN],
    sk: &mut [u8; QRUOV_SK_LEN],
) -> Result<(), Error> {
    let rc =
        unsafe { ffi::agility_qruov_keypair(pk.as_mut_ptr(), sk.as_mut_ptr(), seed_sk.as_ptr()) };
    if rc == 0 { Ok(()) } else { Err(Error::KeyGen) }
}

/// Sign with QR-UOV. `seeds` must be 96 bytes of fresh randomness (y, r, sol).
pub fn qruov_sign(
    sk: &[u8; QRUOV_SK_LEN],
    msg: &[u8],
    seeds: &[u8; 96],
    sig: &mut [u8; QRUOV_SIG_LEN],
) -> Result<(), Error> {
    let rc = unsafe {
        ffi::agility_qruov_sign(
            sig.as_mut_ptr(),
            msg.as_ptr(),
            msg.len(),
            sk.as_ptr(),
            seeds[0..32].as_ptr(),
            seeds[32..64].as_ptr(),
            seeds[64..96].as_ptr(),
        )
    };
    if rc == 0 { Ok(()) } else { Err(Error::Sign) }
}

/// Sizes reported by the C code, used to check the Rust constants.
pub fn c_sizes() -> [usize; 6] {
    unsafe {
        [
            ffi::agility_haetae_pk_len(),
            ffi::agility_haetae_sk_len(),
            ffi::agility_haetae_sig_len(),
            ffi::agility_qruov_pk_len(),
            ffi::agility_qruov_sk_len(),
            ffi::agility_qruov_sig_len(),
        ]
    }
}
