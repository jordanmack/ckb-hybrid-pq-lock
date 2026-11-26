//! Hybrid lock tests: real HAETAE-5 + QR-UOV keys and signatures from the
//! shipped signer (`agility-lock-core::signer`), verified by the built lock
//! binary in CKB-VM through `verify_tx`.
use agility_lock_core::signer::{HybridKey, sign_group};
use agility_lock_core::{Error, LOCK_LEN};
use ckb_testtool::ckb_error::Error as CkbError;
use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{ScriptHashType, TransactionBuilder, TransactionView},
    packed::*,
    prelude::*,
};
use ckb_testtool::context::Context;

/// Default `max_tx_verify_cycles` of a CKB node.
const MAX_TX_CYCLES: u64 = 70_000_000;
const CAPACITY: u64 = 100_000 * 100_000_000;

struct Env {
    ctx: Context,
    lock_out_point: OutPoint,
}

impl Env {
    fn new() -> Self {
        let mut ctx = Context::default();
        let lock_out_point = ctx.deploy_cell_by_name("ckb-agility-lock");
        Env {
            ctx,
            lock_out_point,
        }
    }

    fn lock_script(&mut self, args: &[u8]) -> Script {
        self.ctx
            .build_script_with_hash_type(
                &self.lock_out_point,
                ScriptHashType::Data2,
                Bytes::copy_from_slice(args),
            )
            .expect("lock script")
    }

    fn input(&mut self, lock: &Script) -> CellInput {
        let out_point = self.ctx.create_cell(
            CellOutput::new_builder()
                .capacity(CAPACITY)
                .lock(lock.clone())
                .build(),
            Bytes::new(),
        );
        CellInput::new_builder().previous_output(out_point).build()
    }
}

fn placeholder_witness() -> Vec<u8> {
    WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; LOCK_LEN])).pack())
        .build()
        .as_bytes()
        .to_vec()
}

/// Build a tx spending `inputs`, with one output to `out_lock`.
fn build_tx(
    env: &mut Env,
    inputs: Vec<CellInput>,
    out_lock: &Script,
    witnesses: &[Vec<u8>],
) -> TransactionView {
    let tx = TransactionBuilder::default()
        .inputs(inputs)
        .output(
            CellOutput::new_builder()
                .capacity(1000 * 100_000_000)
                .lock(out_lock.clone())
                .build(),
        )
        .output_data(Bytes::new().pack())
        .witnesses(
            witnesses
                .iter()
                .map(|w| Bytes::from(w.clone()).pack())
                .collect::<Vec<_>>(),
        )
        .build();
    env.ctx.complete_tx(tx)
}

fn with_witnesses(tx: &TransactionView, witnesses: &[Vec<u8>]) -> TransactionView {
    tx.as_advanced_builder()
        .set_witnesses(
            witnesses
                .iter()
                .map(|w| Bytes::from(w.clone()).pack())
                .collect(),
        )
        .build()
}

fn tx_hash(tx: &TransactionView) -> [u8; 32] {
    tx.hash().raw_data().as_ref().try_into().unwrap()
}

/// Assert that verification fails with the lock's exit code `code`.
fn assert_lock_error(result: Result<u64, CkbError>, code: i8) {
    let err = result.expect_err("transaction must be rejected");
    let text = err.to_string();
    assert!(
        text.contains(&format!("error code {code} ")),
        "expected lock exit code {code}, got: {text}"
    );
}

struct Signed {
    env: Env,
    key: HybridKey,
    tx: TransactionView,
    witnesses: Vec<Vec<u8>>,
}

/// One hybrid input, signed by its key.
fn single_spend() -> Signed {
    let mut env = Env::new();
    let key = HybridKey::from_seeds(&[11u8; 64]).unwrap();
    let lock = env.lock_script(&key.args());
    let input = env.input(&lock);
    let mut witnesses = vec![placeholder_witness()];
    let tx = build_tx(&mut env, vec![input], &lock, &witnesses);
    sign_group(&key, &tx_hash(&tx), &mut witnesses, &[0], 1).unwrap();
    let tx = with_witnesses(&tx, &witnesses);
    Signed {
        env,
        key,
        tx,
        witnesses,
    }
}

#[test]
fn valid_single_spend_passes_under_70m_cycles() {
    let s = single_spend();
    let cycles = s
        .env
        .ctx
        .verify_tx(&s.tx, MAX_TX_CYCLES)
        .expect("valid spend");
    println!("valid single-address spend: {cycles} cycles");
    assert!(cycles < MAX_TX_CYCLES);
}

#[test]
fn bad_haetae_signature_fails() {
    let mut s = single_spend();
    let range = agility_lock_core::lock_range(&s.witnesses[0]).unwrap();
    // First byte of the HAETAE signature.
    s.witnesses[0][range.start + agility_lock_core::PUBKEYS_LEN] ^= 1;
    let tx = with_witnesses(&s.tx, &s.witnesses);
    assert_lock_error(
        s.env.ctx.verify_tx(&tx, MAX_TX_CYCLES),
        Error::HaetaeSignature.code(),
    );
}

#[test]
fn bad_qruov_signature_fails() {
    let mut s = single_spend();
    let range = agility_lock_core::lock_range(&s.witnesses[0]).unwrap();
    // Last byte of the QR-UOV signature.
    s.witnesses[0][range.end - 1] ^= 1;
    let tx = with_witnesses(&s.tx, &s.witnesses);
    assert_lock_error(
        s.env.ctx.verify_tx(&tx, MAX_TX_CYCLES),
        Error::QruovSignature.code(),
    );
}

#[test]
fn signature_from_other_key_fails() {
    // The witness carries a different key pair; its hash does not match the args.
    let mut s = single_spend();
    let other = HybridKey::from_seeds(&[12u8; 64]).unwrap();
    sign_group(&other, &tx_hash(&s.tx), &mut s.witnesses, &[0], 1).unwrap();
    let tx = with_witnesses(&s.tx, &s.witnesses);
    assert_lock_error(
        s.env.ctx.verify_tx(&tx, MAX_TX_CYCLES),
        Error::PubkeyHash.code(),
    );
}

#[test]
fn wrong_args_fail() {
    let mut env = Env::new();
    let key = HybridKey::from_seeds(&[11u8; 64]).unwrap();
    let mut args = key.args();
    args[0] ^= 1;
    let lock = env.lock_script(&args);
    let input = env.input(&lock);
    let mut witnesses = vec![placeholder_witness()];
    let tx = build_tx(&mut env, vec![input], &lock, &witnesses);
    sign_group(&key, &tx_hash(&tx), &mut witnesses, &[0], 1).unwrap();
    let tx = with_witnesses(&tx, &witnesses);
    assert_lock_error(
        env.ctx.verify_tx(&tx, MAX_TX_CYCLES),
        Error::PubkeyHash.code(),
    );
}

#[test]
fn short_args_fail() {
    let mut env = Env::new();
    let key = HybridKey::from_seeds(&[11u8; 64]).unwrap();
    let lock = env.lock_script(&key.args()[..20]);
    let input = env.input(&lock);
    let mut witnesses = vec![placeholder_witness()];
    let tx = build_tx(&mut env, vec![input], &lock, &witnesses);
    sign_group(&key, &tx_hash(&tx), &mut witnesses, &[0], 1).unwrap();
    let tx = with_witnesses(&tx, &witnesses);
    assert_lock_error(
        env.ctx.verify_tx(&tx, MAX_TX_CYCLES),
        Error::ArgsLength.code(),
    );
}

#[test]
fn tampered_transaction_fails() {
    // Change an output after signing: the tx hash, and so the message, changes.
    let s = single_spend();
    let output = s.tx.outputs().get(0).unwrap();
    let capacity: u64 = output.capacity().unpack();
    let changed = output.as_builder().capacity(capacity - 1).build();
    let tx =
        s.tx.as_advanced_builder()
            .set_outputs(vec![changed])
            .build();
    assert_lock_error(
        s.env.ctx.verify_tx(&tx, MAX_TX_CYCLES),
        Error::HaetaeSignature.code(),
    );
}

#[test]
fn tampered_extra_witness_fails() {
    // A witness beyond the inputs is part of the message; adding one after signing fails.
    let mut s = single_spend();
    s.witnesses.push(vec![1, 2, 3]);
    let tx = with_witnesses(&s.tx, &s.witnesses);
    assert_lock_error(
        s.env.ctx.verify_tx(&tx, MAX_TX_CYCLES),
        Error::HaetaeSignature.code(),
    );
}

#[test]
fn signature_reused_on_other_tx_fails() {
    // Replay: a valid witness from one tx does not unlock another tx.
    let s = single_spend();
    let mut env = s.env;
    let lock = env.lock_script(&s.key.args());
    let input = env.input(&lock);
    let tx2 = build_tx(&mut env, vec![input], &lock, &s.witnesses);
    assert_lock_error(
        env.ctx.verify_tx(&tx2, MAX_TX_CYCLES),
        Error::HaetaeSignature.code(),
    );
}

#[test]
fn missing_witness_fails() {
    let mut env = Env::new();
    let key = HybridKey::from_seeds(&[11u8; 64]).unwrap();
    let lock = env.lock_script(&key.args());
    let input = env.input(&lock);
    let tx = build_tx(&mut env, vec![input], &lock, &[]);
    assert_lock_error(env.ctx.verify_tx(&tx, MAX_TX_CYCLES), 11);
}

#[test]
fn wrong_lock_length_fails() {
    let mut env = Env::new();
    let key = HybridKey::from_seeds(&[11u8; 64]).unwrap();
    let lock = env.lock_script(&key.args());
    let input = env.input(&lock);
    let witness = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; 65])).pack())
        .build()
        .as_bytes()
        .to_vec();
    let tx = build_tx(&mut env, vec![input], &lock, &[witness]);
    assert_lock_error(
        env.ctx.verify_tx(&tx, MAX_TX_CYCLES),
        Error::LockLength.code(),
    );
}

#[test]
fn several_inputs_one_address_passes() {
    let mut env = Env::new();
    let key = HybridKey::from_seeds(&[21u8; 64]).unwrap();
    let lock = env.lock_script(&key.args());
    let inputs: Vec<_> = (0..3).map(|_| env.input(&lock)).collect();
    // Only the first group witness carries the signature.
    let mut witnesses = vec![placeholder_witness(), Vec::new(), Vec::new()];
    let tx = build_tx(&mut env, inputs, &lock, &witnesses);
    sign_group(&key, &tx_hash(&tx), &mut witnesses, &[0, 1, 2], 3).unwrap();
    let tx = with_witnesses(&tx, &witnesses);
    let cycles = env
        .ctx
        .verify_tx(&tx, MAX_TX_CYCLES)
        .expect("three inputs, one signature");
    println!("three inputs, one address: {cycles} cycles");
    assert!(cycles < MAX_TX_CYCLES);

    // Changing a non-first group witness after signing must fail.
    let mut bad = witnesses.clone();
    bad[2] = vec![9];
    assert_lock_error(
        env.ctx.verify_tx(&with_witnesses(&tx, &bad), MAX_TX_CYCLES),
        Error::HaetaeSignature.code(),
    );
}

#[test]
fn two_hybrid_addresses_pass() {
    let mut env = Env::new();
    let a = HybridKey::from_seeds(&[31u8; 64]).unwrap();
    let b = HybridKey::from_seeds(&[32u8; 64]).unwrap();
    let lock_a = env.lock_script(&a.args());
    let lock_b = env.lock_script(&b.args());
    let inputs = vec![env.input(&lock_a), env.input(&lock_b)];
    let mut witnesses = vec![placeholder_witness(), placeholder_witness()];
    let tx = build_tx(&mut env, inputs, &lock_a, &witnesses);
    let h = tx_hash(&tx);
    sign_group(&a, &h, &mut witnesses, &[0], 2).unwrap();
    sign_group(&b, &h, &mut witnesses, &[1], 2).unwrap();
    let tx = with_witnesses(&tx, &witnesses);
    let cycles = env
        .ctx
        .verify_tx(&tx, MAX_TX_CYCLES)
        .expect("two hybrid groups");
    println!("two hybrid addresses: {cycles} cycles");
    assert!(cycles < MAX_TX_CYCLES);

    // If B's group carries A's signature, B's group fails.
    let mut swapped = witnesses.clone();
    swapped[1] = witnesses[0].clone();
    assert_lock_error(
        env.ctx
            .verify_tx(&with_witnesses(&tx, &swapped), MAX_TX_CYCLES),
        Error::PubkeyHash.code(),
    );
}

#[test]
fn mixed_with_secp256k1_passes() {
    use ckb_crypto::secp::Generator;
    let mut env = Env::new();
    let secp_bin = ckb_system_scripts::BUNDLED_CELL
        .get("specs/cells/secp256k1_blake160_sighash_all")
        .unwrap();
    let secp_data = ckb_system_scripts::BUNDLED_CELL
        .get("specs/cells/secp256k1_data")
        .unwrap();
    let secp_out_point = env.ctx.deploy_cell(Bytes::from(secp_bin.to_vec()));
    let secp_data_out_point = env.ctx.deploy_cell(Bytes::from(secp_data.to_vec()));

    let secp_key = Generator::random_privkey();
    let secp_pub = secp_key.pubkey().unwrap();
    let blake160 = &ckb_hash::blake2b_256(secp_pub.serialize())[..20];
    let secp_lock = env
        .ctx
        .build_script_with_hash_type(
            &secp_out_point,
            ScriptHashType::Data,
            Bytes::copy_from_slice(blake160),
        )
        .unwrap();

    let hybrid = HybridKey::from_seeds(&[41u8; 64]).unwrap();
    let hybrid_lock = env.lock_script(&hybrid.args());

    let inputs = vec![env.input(&hybrid_lock), env.input(&secp_lock)];
    let secp_placeholder = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; 65])).pack())
        .build()
        .as_bytes()
        .to_vec();
    let mut witnesses = vec![placeholder_witness(), secp_placeholder];
    let tx = build_tx(&mut env, inputs, &hybrid_lock, &witnesses);
    // The secp256k1 lock reads secp256k1_data through a cell dep.
    let tx = tx
        .as_advanced_builder()
        .cell_dep(
            CellDep::new_builder()
                .out_point(secp_data_out_point)
                .build(),
        )
        .build();
    let h = tx_hash(&tx);
    sign_group(&hybrid, &h, &mut witnesses, &[0], 2).unwrap();

    // secp256k1 sighash-all over its own group (input 1), with the lock zero-filled.
    let mut hasher = agility_lock_core::SighashAll::new(&h);
    hasher.add_witness(&witnesses[1]);
    let message = hasher.finish();
    let sig = secp_key
        .sign_recoverable(&message.into())
        .unwrap()
        .serialize();
    witnesses[1] = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(sig)).pack())
        .build()
        .as_bytes()
        .to_vec();

    let tx = with_witnesses(&tx, &witnesses);
    let cycles = env
        .ctx
        .verify_tx(&tx, MAX_TX_CYCLES)
        .expect("hybrid + secp256k1");
    println!("hybrid + secp256k1: {cycles} cycles");
    assert!(cycles < MAX_TX_CYCLES);
}

#[test]
fn signer_rejects_missing_group_witness() {
    let key = HybridKey::from_seeds(&[11u8; 64]).unwrap();
    let mut witnesses = vec![placeholder_witness()];
    let r = sign_group(&key, &[0u8; 32], &mut witnesses, &[0, 1], 2);
    assert!(r.is_err());
}

#[test]
fn key_file_roundtrip() {
    let key = HybridKey::generate().unwrap();
    let file = key.to_key_file();
    let again = HybridKey::from_key_file(&file).unwrap();
    assert_eq!(key.args(), again.args());
    assert_eq!(key.pubkeys(), again.pubkeys());
    assert!(HybridKey::from_key_file(&file[1..]).is_err());
}
