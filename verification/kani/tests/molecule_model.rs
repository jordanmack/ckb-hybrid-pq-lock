//! Differential test (not a proof): the `models::witness_args_verify` model that the
//! Kani proofs use must agree with the real molecule `WitnessArgsReader::verify`.
//! Run with `cargo test` in verification/kani (`make verify` does this).

use agility_fv::models::witness_args_verify;
use ckb_gen_types::packed::{BytesOpt, WitnessArgs, WitnessArgsReader};
use ckb_gen_types::prelude::*;

fn real(w: &[u8]) -> bool {
    WitnessArgsReader::verify(w, false).is_ok()
}

fn check(w: &[u8]) {
    assert_eq!(witness_args_verify(w), real(w), "model and molecule disagree on {w:02x?}");
}

/// A small deterministic generator, so failures reproduce.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn opt(b: Option<Vec<u8>>) -> BytesOpt {
    BytesOpt::new_builder().set(b.map(|v| v.pack())).build()
}

fn valid(rng: &mut Rng) -> Vec<u8> {
    let mut field = || match rng.below(3) {
        0 => None,
        1 => Some(vec![]),
        _ => Some((0..rng.below(40)).map(|i| i as u8).collect()),
    };
    WitnessArgs::new_builder()
        .lock(opt(field()))
        .input_type(opt(field()))
        .output_type(opt(field()))
        .build()
        .as_slice()
        .to_vec()
}

#[test]
fn every_short_input_agrees() {
    // All inputs of 0..=3 bytes, and all 4-byte inputs with bytes from a small set.
    for len in 0..=3usize {
        for x in 0..(1u32 << (8 * len)) {
            check(&x.to_le_bytes()[..len]);
        }
    }
    let vals = [0u8, 1, 3, 4, 8, 12, 16, 20, 0xff];
    for a in vals {
        for b in vals {
            for c in vals {
                for d in vals {
                    check(&[a, b, c, d]);
                }
            }
        }
    }
}

#[test]
fn valid_witnesses_agree() {
    let mut rng = Rng(0x5eed_0001);
    for _ in 0..20_000 {
        let w = valid(&mut rng);
        assert!(real(&w));
        check(&w);
    }
}

#[test]
fn mutated_witnesses_agree() {
    // Valid witnesses with header words changed, bytes flipped, or the length changed.
    let mut rng = Rng(0x5eed_0002);
    let mut accepted = 0;
    let mut rejected = 0;
    for _ in 0..200_000 {
        let mut w = valid(&mut rng);
        match rng.below(5) {
            0 => {
                // Replace one header word (total size or an offset) with a nearby or random value.
                let word = rng.below(4) as usize * 4;
                let old = u32::from_le_bytes(w[word..word + 4].try_into().unwrap());
                let new = match rng.below(3) {
                    0 => old.wrapping_add(rng.below(9) as u32).wrapping_sub(4),
                    1 => rng.below(w.len() as u64 + 8) as u32,
                    _ => rng.next() as u32,
                };
                w[word..word + 4].copy_from_slice(&new.to_le_bytes());
            }
            1 => {
                let i = rng.below(w.len() as u64) as usize;
                w[i] ^= 1 << rng.below(8);
            }
            2 => {
                let n = rng.below(w.len() as u64 + 1) as usize;
                w.truncate(n);
            }
            3 => {
                for _ in 0..=rng.below(4) {
                    w.push(rng.next() as u8);
                }
            }
            _ => {
                // Change a field's length word, keeping the header.
                let off = u32::from_le_bytes(w[4..8].try_into().unwrap()) as usize;
                if off + 4 <= w.len() {
                    let v = rng.below(48) as u32;
                    w[off..off + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
        }
        if real(&w) { accepted += 1 } else { rejected += 1 }
        check(&w);
    }
    assert!(accepted > 1000 && rejected > 1000, "weak test: {accepted} accepted, {rejected} rejected");
}

#[test]
fn compatible_mode_is_not_used() {
    // The model is for compatible = false, which is what lock_range uses (from_slice).
    // A 4-field table is valid only in compatible mode, and the model rejects it.
    let mut w = Vec::new();
    for v in [20u32, 20, 20, 20, 20] {
        w.extend_from_slice(&v.to_le_bytes());
    }
    assert!(!real(&w));
    assert!(WitnessArgsReader::verify(&w, true).is_ok());
    check(&w);
}
