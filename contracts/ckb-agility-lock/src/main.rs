#![cfg_attr(not(any(feature = "library", test)), no_std)]
#![cfg_attr(not(test), no_main)]

//! ckb-agility hybrid lock: HAETAE-5 AND QR-UOV 1q127L3 (SHAKE).
//! See `agility-lock-core` for the message, witness, and args formats.

#[cfg(any(feature = "library", test))]
extern crate alloc;

#[cfg(not(any(feature = "library", test)))]
ckb_std::entry!(program_entry);
#[cfg(not(any(feature = "library", test)))]
// 16 KB fixed heap and about 1.2 MB dynamic heap (witnesses are about 30 KB).
ckb_std::default_alloc!(16384, 1258306, 64);

use agility_lock_core::{Error, SighashAll, lock_range, verify_lock};
use ckb_std::ckb_constants::Source;
use ckb_std::error::SysError;
use ckb_std::high_level::{QueryIter, load_input_since, load_script, load_tx_hash, load_witness};

/// Exit codes for syscall failures; lock check failures use `Error::code`.
const ERROR_SYSCALL: i8 = 10;
const ERROR_NO_WITNESS: i8 = 11;

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(code) => code,
    }
}

fn run() -> Result<(), i8> {
    let script = load_script().map_err(|_| ERROR_SYSCALL)?;
    let args = script.args().raw_data();
    let tx_hash = load_tx_hash().map_err(|_| ERROR_SYSCALL)?;

    let first = match load_witness(0, Source::GroupInput) {
        Ok(w) => w,
        Err(SysError::IndexOutOfBound) => return Err(ERROR_NO_WITNESS),
        Err(_) => return Err(ERROR_SYSCALL),
    };
    let range = lock_range(&first).map_err(Error::code)?;

    // Same order as secp256k1_blake160_sighash_all.
    let mut hasher = SighashAll::new(&tx_hash);
    hasher.add_zeroed_witness(&first, range.clone());
    hash_witnesses_from(&mut hasher, 1, Source::GroupInput)?;
    let inputs_len = QueryIter::new(load_input_since, Source::Input).count();
    hash_witnesses_from(&mut hasher, inputs_len, Source::Input)?;
    let message = hasher.finish();

    verify_lock(&args, &first[range], &message).map_err(Error::code)
}

/// Hash witnesses from `start` until the first missing index of `source`.
fn hash_witnesses_from(hasher: &mut SighashAll, start: usize, source: Source) -> Result<(), i8> {
    let mut i = start;
    loop {
        match load_witness(i, source) {
            Ok(w) => hasher.add_witness(&w),
            Err(SysError::IndexOutOfBound) => return Ok(()),
            Err(_) => return Err(ERROR_SYSCALL),
        }
        i += 1;
    }
}
