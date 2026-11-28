//! Models of external code that the proofs use in place of the real code.
//!
//! Each model is a trusted assumption (see docs/formal-verification/report.md).
//! `tests/molecule_model.rs` checks `witness_args_verify` against the real
//! molecule code on many inputs.

const NUMBER_SIZE: usize = 4;
const FIELD_COUNT: usize = 3;

fn num(s: &[u8], at: usize) -> usize {
    u32::from_le_bytes([s[at], s[at + 1], s[at + 2], s[at + 3]]) as usize
}

/// Model of molecule `BytesReader::verify` (a `u32` length, then that many bytes).
pub fn bytes_verify(s: &[u8]) -> bool {
    s.len() >= NUMBER_SIZE && s.len() == NUMBER_SIZE + num(s, 0)
}

/// Model of molecule `BytesOptReader::verify` (empty means `None`).
pub fn bytes_opt_verify(s: &[u8]) -> bool {
    s.is_empty() || bytes_verify(s)
}

/// Model of molecule `WitnessArgsReader::verify(slice, false)`.
///
/// It follows the same steps as the generated code in ckb-gen-types 1.1
/// (`blockchain.rs`), without the error strings and the offsets `Vec`.
pub fn witness_args_verify(s: &[u8]) -> bool {
    let len = s.len();
    if len < NUMBER_SIZE || num(s, 0) != len {
        return false;
    }
    if len < NUMBER_SIZE * 2 {
        return false;
    }
    let first = num(s, NUMBER_SIZE);
    if !first.is_multiple_of(NUMBER_SIZE) || first < NUMBER_SIZE * 2 || len < first {
        return false;
    }
    if first / NUMBER_SIZE - 1 != FIELD_COUNT {
        return false;
    }
    let o = [num(s, 4), num(s, 8), num(s, 12), len];
    if o[0] > o[1] || o[1] > o[2] || o[2] > o[3] {
        return false;
    }
    bytes_opt_verify(&s[o[0]..o[1]])
        && bytes_opt_verify(&s[o[1]..o[2]])
        && bytes_opt_verify(&s[o[2]..o[3]])
}
