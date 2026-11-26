//! Known-answer tests: the vendored C code (built natively, through the
//! shipped Rust API) must accept the official first KAT vectors.
use agility_crypto::*;

fn kat(text: &str, key: &str) -> Vec<u8> {
    let line = text
        .lines()
        .find(|l| l.starts_with(&format!("{key} = ")))
        .unwrap_or_else(|| panic!("missing {key}"));
    let hex = line.split(" = ").nth(1).unwrap().trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

const HAETAE_KAT: &str = include_str!("kat/haetae5_count0.rsp");
const QRUOV_KAT: &str = include_str!("kat/qruov_1q127L3_shake_count0.rsp");

#[test]
fn rust_sizes_match_c() {
    assert_eq!(
        c_sizes(),
        [
            HAETAE_PK_LEN,
            HAETAE_SK_LEN,
            HAETAE_SIG_LEN,
            QRUOV_PK_LEN,
            QRUOV_SK_LEN,
            QRUOV_SIG_LEN
        ]
    );
}

#[test]
fn haetae5_kat_keygen_sign_verify() {
    let pk = kat(HAETAE_KAT, "pk");
    let sk = kat(HAETAE_KAT, "sk");
    let msg = kat(HAETAE_KAT, "msg");
    let sig = kat(HAETAE_KAT, "sig");
    let ctx = kat(HAETAE_KAT, "ctx");
    let keygen_seed: [u8; 32] = kat(HAETAE_KAT, "keygen_seed").try_into().unwrap();
    let rnd: [u8; 32] = kat(HAETAE_KAT, "rnd").try_into().unwrap();
    assert_eq!(pk.len(), HAETAE_PK_LEN);
    assert_eq!(sig.len(), HAETAE_SIG_LEN);

    // Key generation and signing reproduce the published bytes exactly.
    let mut pk2 = [0u8; HAETAE_PK_LEN];
    let mut sk2 = [0u8; HAETAE_SK_LEN];
    haetae_keypair(&keygen_seed, &mut pk2, &mut sk2).unwrap();
    assert_eq!(&pk2[..], &pk[..]);
    assert_eq!(&sk2[..], &sk[..]);
    let mut sig2 = [0u8; HAETAE_SIG_LEN];
    haetae_sign_with_context(&sk2, &msg, &ctx, &rnd, &mut sig2).unwrap();
    assert_eq!(&sig2[..], &sig[..]);

    assert!(haetae_verify_with_context(&pk, &msg, &ctx, &sig));
    // The lock uses the empty context, so the KAT signature must not pass there.
    assert!(!haetae_verify(&pk, &msg, &sig));

    let mut bad_msg = msg.clone();
    bad_msg[0] ^= 1;
    assert!(!haetae_verify_with_context(&pk, &bad_msg, &ctx, &sig));
    let mut bad_sig = sig.clone();
    bad_sig[100] ^= 1;
    assert!(!haetae_verify_with_context(&pk, &msg, &ctx, &bad_sig));
}

#[test]
fn qruov_kat_keygen_and_verify() {
    let pk = kat(QRUOV_KAT, "pk");
    let sk = kat(QRUOV_KAT, "sk");
    let msg = kat(QRUOV_KAT, "msg");
    let sm = kat(QRUOV_KAT, "sm");
    let sig = &sm[..QRUOV_SIG_LEN];
    assert_eq!(&sm[QRUOV_SIG_LEN..], &msg[..]);

    // The QR-UOV secret key is the 32-byte seed, so key generation is checkable.
    let mut pk2 = [0u8; QRUOV_PK_LEN];
    let mut sk2 = [0u8; QRUOV_SK_LEN];
    qruov_keypair(&sk.clone().try_into().unwrap(), &mut pk2, &mut sk2).unwrap();
    assert_eq!(&pk2[..], &pk[..]);
    assert_eq!(&sk2[..], &sk[..]);

    assert!(qruov_verify(&pk, &msg, sig));
    let mut bad_msg = msg.clone();
    bad_msg[0] ^= 1;
    assert!(!qruov_verify(&pk, &bad_msg, sig));
    let mut bad_sig = sig.to_vec();
    bad_sig[0] ^= 1;
    assert!(!qruov_verify(&pk, &msg, &bad_sig));
}

#[test]
fn haetae5_sign_roundtrip() {
    let mut pk = [0u8; HAETAE_PK_LEN];
    let mut sk = [0u8; HAETAE_SK_LEN];
    haetae_keypair(&[7u8; 32], &mut pk, &mut sk).unwrap();
    let msg = [0x42u8; 32];
    let mut sig = [0u8; HAETAE_SIG_LEN];
    haetae_sign(&sk, &msg, &[9u8; 32], &mut sig).unwrap();
    assert!(haetae_verify(&pk, &msg, &sig));
    assert!(!haetae_verify(&pk, &[0x43u8; 32], &sig));

    let mut pk_other = [0u8; HAETAE_PK_LEN];
    haetae_keypair(&[8u8; 32], &mut pk_other, &mut sk).unwrap();
    assert!(!haetae_verify(&pk_other, &msg, &sig));
}

#[test]
fn qruov_sign_roundtrip() {
    let mut pk = [0u8; QRUOV_PK_LEN];
    let mut sk = [0u8; QRUOV_SK_LEN];
    qruov_keypair(&[3u8; 32], &mut pk, &mut sk).unwrap();
    let msg = [0x42u8; 32];
    let mut sig = [0u8; QRUOV_SIG_LEN];
    let mut seeds = [0u8; 96];
    for (i, b) in seeds.iter_mut().enumerate() {
        *b = i as u8;
    }
    qruov_sign(&sk, &msg, &seeds, &mut sig).unwrap();
    assert!(qruov_verify(&pk, &msg, &sig));
    assert!(!qruov_verify(&pk, &[0x43u8; 32], &sig));
}

#[test]
fn wrong_lengths_rejected() {
    let pk = kat(HAETAE_KAT, "pk");
    let msg = kat(HAETAE_KAT, "msg");
    let sig = kat(HAETAE_KAT, "sig");
    assert!(!haetae_verify(&pk[1..], &msg, &sig));
    assert!(!haetae_verify(&pk, &msg, &sig[1..]));
    let qpk = kat(QRUOV_KAT, "pk");
    let sm = kat(QRUOV_KAT, "sm");
    assert!(!qruov_verify(&qpk, &msg, &sm[..QRUOV_SIG_LEN - 1]));
    assert!(!qruov_verify(&qpk[1..], &msg, &sm[..QRUOV_SIG_LEN]));
}
