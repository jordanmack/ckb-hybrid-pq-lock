//! Transaction plans: build, sign, tamper, save, load.
use crate::chain::Chain;
use crate::{decode_hex, format_ckb, hex};
use agility_lock_core::signer::{HybridKey, sign_group};
use agility_lock_core::{LOCK_LEN, PUBKEYS_LEN, SighashAll, lock_range};
use anyhow::{Context, Result, bail};
use ckb_crypto::secp::Privkey;
use ckb_hash::blake2b_256;
use ckb_sdk::constants::{SIGHASH_TYPE_HASH, TYPE_ID_CODE_HASH};
use ckb_sdk::{Address, AddressPayload, NetworkType};
use ckb_types::core::{DepType, ScriptHashType, TransactionBuilder, TransactionView};
use ckb_types::{H256, bytes::Bytes, packed, prelude::*};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::str::FromStr;

/// Testnet genesis dep group for secp256k1_blake160_sighash_all.
const SECP_DEP_GROUP_TX: &str = "f8de3bb47d055cdf460d93a2a6e1b05f7432f9777c8c474abf4eec1d4aee5d37";
const SECP_WITNESS_LOCK_LEN: usize = 65;
const ONE_CKB: u64 = 100_000_000;

pub enum Signer {
    Hybrid(Box<HybridKey>),
    Secp(Privkey),
}

/// Where the hybrid lock code lives on chain.
#[derive(Serialize, Deserialize, Clone)]
pub struct Deployment {
    pub network: String,
    /// Type ID type script hash: the lock's code hash (hash_type "type").
    pub code_hash: String,
    pub hash_type: String,
    pub tx_hash: String,
    pub index: u32,
    pub type_id_args: String,
    pub data_hash: String,
    pub binary_size: usize,
}

impl Deployment {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read deployment {}", path.display()))?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn code_hash(&self) -> Result<packed::Byte32> {
        Ok(h256(&self.code_hash)?.pack())
    }

    pub fn cell_dep(&self) -> Result<packed::CellDep> {
        Ok(packed::CellDep::new_builder()
            .out_point(out_point(&self.tx_hash, self.index)?)
            .dep_type(DepType::Code)
            .build())
    }
}

impl Signer {
    pub fn lock_script(&self, dep: Option<&Deployment>) -> Result<packed::Script> {
        match self {
            Signer::Hybrid(k) => {
                let dep = dep.context("hybrid lock needs a deployment record (--deployment)")?;
                Ok(packed::Script::new_builder()
                    .code_hash(dep.code_hash()?)
                    .hash_type(ScriptHashType::Type)
                    .args(Bytes::copy_from_slice(&k.args()).pack())
                    .build())
            }
            Signer::Secp(k) => {
                let pubkey = k.pubkey().map_err(|e| anyhow::anyhow!("{e}"))?;
                let args = &blake2b_256(pubkey.serialize())[..20];
                Ok(packed::Script::new_builder()
                    .code_hash(SIGHASH_TYPE_HASH.pack())
                    .hash_type(ScriptHashType::Type)
                    .args(Bytes::copy_from_slice(args).pack())
                    .build())
            }
        }
    }

    fn witness_lock_len(&self) -> usize {
        match self {
            Signer::Hybrid(_) => LOCK_LEN,
            Signer::Secp(_) => SECP_WITNESS_LOCK_LEN,
        }
    }
}

pub fn h256(s: &str) -> Result<H256> {
    H256::from_str(s.trim_start_matches("0x")).with_context(|| format!("bad hash {s}"))
}

pub fn out_point(tx_hash: &str, index: u32) -> Result<packed::OutPoint> {
    Ok(packed::OutPoint::new_builder()
        .tx_hash(h256(tx_hash)?.pack())
        .index(index)
        .build())
}

pub fn parse_out_point(s: &str) -> Result<packed::OutPoint> {
    let (h, i) = s
        .split_once(':')
        .context("out point must be TX_HASH:INDEX")?;
    out_point(h, i.parse()?)
}

pub fn address_of(lock: &packed::Script) -> String {
    Address::new(
        NetworkType::Testnet,
        AddressPayload::from(lock.clone()),
        true,
    )
    .to_string()
}

pub fn parse_address(s: &str) -> Result<packed::Script> {
    let addr = Address::from_str(s).map_err(|e| anyhow::anyhow!("bad address {s}: {e}"))?;
    if addr.network() != NetworkType::Testnet {
        bail!("only testnet addresses are supported");
    }
    Ok(packed::Script::from(addr.payload()))
}

pub fn parse_receiver(s: &str) -> Result<(packed::Script, u64)> {
    let (addr, amount) = s.rsplit_once(':').context("receiver must be ADDRESS:CKB")?;
    Ok((parse_address(addr)?, parse_ckb(amount)?))
}

pub fn parse_ckb(s: &str) -> Result<u64> {
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if frac.len() > 8 {
        bail!("at most 8 decimals: {s}");
    }
    let frac_padded = format!("{frac:0<8}");
    Ok(whole.parse::<u64>()? * ONE_CKB + frac_padded.parse::<u64>()?)
}

fn secp_dep() -> Result<packed::CellDep> {
    Ok(packed::CellDep::new_builder()
        .out_point(out_point(SECP_DEP_GROUP_TX, 0)?)
        .dep_type(DepType::DepGroup)
        .build())
}

fn placeholder(lock_len: usize) -> Bytes {
    packed::WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; lock_len])).pack())
        .build()
        .as_bytes()
}

fn min_capacity(output: &packed::CellOutput, data_len: usize) -> u64 {
    output
        .occupied_capacity(ckb_types::core::Capacity::bytes(data_len).unwrap())
        .unwrap()
        .as_u64()
}

/// Fee for a serialized transaction at `fee_rate` shannons per 1000 bytes.
/// The node adds 4 bytes for the transaction's offset in the block.
fn fee_for(tx: &TransactionView, fee_rate: u64) -> u64 {
    let size = tx.data().as_reader().serialized_size_in_block() as u64;
    (size * fee_rate).div_ceil(1000)
}

/// Saved plan: the transaction plus what each input group needs to sign.
#[derive(Serialize, Deserialize)]
pub struct PlanFile {
    tx: ckb_jsonrpc_types::Transaction,
    /// Lock script hash (hex) per input, to find groups when signing.
    input_lock_hashes: Vec<String>,
    /// Input lock scripts (hex molecule) per input.
    input_locks: Vec<String>,
}

pub struct Plan {
    pub tx: TransactionView,
    pub input_locks: Vec<packed::Script>,
}

impl Plan {
    pub fn save(&self, path: &Path) -> Result<()> {
        let file = PlanFile {
            tx: self.tx.data().into(),
            input_lock_hashes: self
                .input_locks
                .iter()
                .map(|l| format!("0x{}", hex(l.calc_script_hash().as_slice())))
                .collect(),
            input_locks: self
                .input_locks
                .iter()
                .map(|l| format!("0x{}", hex(l.as_slice())))
                .collect(),
        };
        if let Some(d) = path.parent() {
            fs::create_dir_all(d)?;
        }
        fs::write(path, serde_json::to_string_pretty(&file)?)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let file: PlanFile = serde_json::from_str(&text)?;
        let tx: packed::Transaction = file.tx.into();
        let input_locks = file
            .input_locks
            .iter()
            .map(|h| {
                let b = decode_hex(h)?;
                packed::Script::from_slice(&b).map_err(|e| anyhow::anyhow!("lock script: {e}"))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Plan {
            tx: tx.into_view(),
            input_locks,
        })
    }

    pub fn hash_hex(&self) -> String {
        format!("0x{}", hex(self.tx.hash().as_slice()))
    }

    /// Input indices grouped by lock script hash, in first-seen order.
    fn groups(&self) -> Vec<(packed::Script, Vec<usize>)> {
        let mut order: Vec<packed::Byte32> = Vec::new();
        let mut map: BTreeMap<Vec<u8>, (packed::Script, Vec<usize>)> = BTreeMap::new();
        for (i, lock) in self.input_locks.iter().enumerate() {
            let h = lock.calc_script_hash();
            let e = map.entry(h.as_slice().to_vec()).or_insert_with(|| {
                order.push(h.clone());
                (lock.clone(), Vec::new())
            });
            e.1.push(i);
        }
        order
            .into_iter()
            .map(|h| map.remove(h.as_slice()).unwrap())
            .collect()
    }

    pub fn sign(&mut self, signers: &[Signer], dep: Option<&Deployment>) -> Result<()> {
        let tx_hash: [u8; 32] = self.tx.hash().raw_data().as_ref().try_into().unwrap();
        let inputs_len = self.tx.inputs().len();
        let mut witnesses: Vec<Vec<u8>> = self
            .tx
            .witnesses()
            .into_iter()
            .map(|w| w.raw_data().to_vec())
            .collect();
        for (lock, indices) in self.groups() {
            let signer = signers
                .iter()
                .find(|s| s.lock_script(dep).map(|l| l == lock).unwrap_or(false))
                .with_context(|| {
                    format!("no key given for input group lock {}", address_of(&lock))
                })?;
            match signer {
                Signer::Hybrid(k) => {
                    sign_group(k, &tx_hash, &mut witnesses, &indices, inputs_len)
                        .map_err(|e| anyhow::anyhow!("hybrid signing: {e}"))?;
                }
                Signer::Secp(k) => sign_secp(k, &tx_hash, &mut witnesses, &indices, inputs_len)?,
            }
        }
        self.tx = self
            .tx
            .as_advanced_builder()
            .set_witnesses(
                witnesses
                    .into_iter()
                    .map(|w| Bytes::from(w).pack())
                    .collect(),
            )
            .build();
        Ok(())
    }

    pub fn tamper(&mut self, what: &str) -> Result<()> {
        let mut witnesses: Vec<Vec<u8>> = self
            .tx
            .witnesses()
            .into_iter()
            .map(|w| w.raw_data().to_vec())
            .collect();
        let hybrid_first = (0..witnesses.len())
            .find(|&i| lock_range(&witnesses[i]).is_ok())
            .context("no hybrid witness to tamper with")?;
        let range = lock_range(&witnesses[hybrid_first]).unwrap();
        match what {
            "haetae-sig" => witnesses[hybrid_first][range.start + PUBKEYS_LEN] ^= 1,
            "qruov-sig" => witnesses[hybrid_first][range.end - 1] ^= 1,
            "pubkey" => witnesses[hybrid_first][range.start] ^= 1,
            "output-capacity" => {
                let out = self.tx.outputs().get(0).context("no output")?;
                let cap: u64 = out.capacity().unpack();
                let changed = out.as_builder().capacity(cap - ONE_CKB).build();
                let mut outs: Vec<_> = self.tx.outputs().into_iter().collect();
                outs[0] = changed;
                self.tx = self.tx.as_advanced_builder().set_outputs(outs).build();
                return Ok(());
            }
            _ => bail!("unknown tamper kind {what}"),
        }
        self.tx = self
            .tx
            .as_advanced_builder()
            .set_witnesses(
                witnesses
                    .into_iter()
                    .map(|w| Bytes::from(w).pack())
                    .collect(),
            )
            .build();
        Ok(())
    }

    pub fn print_summary(&self) {
        println!("tx hash (before signing): {}", self.hash_hex());
        let size = self.tx.data().as_reader().serialized_size_in_block();
        println!("size in block: {size} bytes");
        let mut in_total = 0u64;
        println!("inputs: {}", self.tx.inputs().len());
        for (i, lock) in self.input_locks.iter().enumerate() {
            println!("  [{i}] {}", address_of(lock));
        }
        println!("outputs:");
        for o in self.tx.outputs() {
            let c: u64 = o.capacity().unpack();
            in_total += c;
            let ty = if o.type_().is_some() {
                " (with type script)"
            } else {
                ""
            };
            println!("  {} CKB -> {}{ty}", format_ckb(c), address_of(&o.lock()));
        }
        println!("total out: {} CKB", format_ckb(in_total));
    }
}

/// secp256k1_blake160_sighash_all signature for one group.
fn sign_secp(
    key: &Privkey,
    tx_hash: &[u8; 32],
    witnesses: &mut [Vec<u8>],
    group: &[usize],
    inputs_len: usize,
) -> Result<()> {
    let first = group[0];
    let range = lock_range_len(&witnesses[first], SECP_WITNESS_LOCK_LEN)?;
    let mut h = SighashAll::new(tx_hash);
    h.add_zeroed_witness(&witnesses[first], range.clone());
    for &i in &group[1..] {
        h.add_witness(witnesses.get(i).context("missing group witness")?);
    }
    for w in witnesses.iter().skip(inputs_len) {
        h.add_witness(w);
    }
    let message = h.finish();
    let sig = key
        .sign_recoverable(&message.into())
        .map_err(|e| anyhow::anyhow!("secp256k1 sign: {e}"))?
        .serialize();
    witnesses[first][range].copy_from_slice(&sig);
    Ok(())
}

/// Byte range of the `WitnessArgs.lock` payload, which must be `len` bytes.
fn lock_range_len(witness: &[u8], len: usize) -> Result<std::ops::Range<usize>> {
    let reader =
        packed::WitnessArgsReader::from_slice(witness).context("witness is not WitnessArgs")?;
    let raw = reader
        .lock()
        .to_opt()
        .context("witness has no lock")?
        .raw_data();
    if raw.len() != len {
        bail!("witness lock is {} bytes, expected {len}", raw.len());
    }
    let start = raw.as_ptr() as usize - witness.as_ptr() as usize;
    Ok(start..start + len)
}

pub struct CellPick {
    pub min: usize,
    pub max: usize,
}

/// Build a transfer from the cells of `signers` to `receivers`.
/// Change goes back to the first signer's lock.
pub fn build_transfer(
    chain: &Chain,
    dep: Option<&Deployment>,
    signers: &[Signer],
    receivers: &[(packed::Script, u64)],
    pick: CellPick,
    fee_rate: u64,
) -> Result<Plan> {
    let mut outputs: Vec<packed::CellOutput> = Vec::new();
    let mut out_total = 0u64;
    for (lock, amount) in receivers {
        let o = packed::CellOutput::new_builder()
            .capacity(*amount)
            .lock(lock.clone())
            .build();
        let min = min_capacity(&o, 0);
        if *amount < min {
            bail!(
                "output of {} CKB is below the {} CKB minimum",
                format_ckb(*amount),
                format_ckb(min)
            );
        }
        out_total += amount;
        outputs.push(o);
    }

    let mut inputs = Vec::new();
    let mut input_locks = Vec::new();
    let mut witnesses = Vec::new();
    let mut in_total = 0u64;
    let mut need_hybrid = false;
    let mut need_secp = false;
    for (si, s) in signers.iter().enumerate() {
        let lock = s.lock_script(dep)?;
        let cells = chain.plain_cells(&lock)?;
        if cells.len() < pick.min {
            bail!(
                "{} has {} plain cells, need at least {}",
                address_of(&lock),
                cells.len(),
                pick.min
            );
        }
        // Take `min` cells; then, for the last signer only, keep taking while
        // short of funds (up to `max`, 0 = no limit).
        let last = si + 1 == signers.len();
        for (taken, c) in cells.into_iter().enumerate() {
            let short = in_total < out_total + 62 * ONE_CKB;
            let room = pick.max == 0 || taken < pick.max;
            if taken >= pick.min && !(last && short && room) {
                break;
            }
            let cap: u64 = c.output.capacity().unpack();
            in_total += cap;
            inputs.push(
                packed::CellInput::new_builder()
                    .previous_output(c.out_point.clone())
                    .build(),
            );
            input_locks.push(lock.clone());
            witnesses.push(if taken == 0 {
                placeholder(s.witness_lock_len())
            } else {
                Bytes::new()
            });
        }
        match s {
            Signer::Hybrid(_) => need_hybrid = true,
            Signer::Secp(_) => need_secp = true,
        }
    }

    let mut cell_deps = Vec::new();
    if need_hybrid {
        cell_deps.push(dep.context("hybrid inputs need --deployment")?.cell_dep()?);
    }
    if need_secp {
        cell_deps.push(secp_dep()?);
    }

    let change_lock = input_locks.first().context("no inputs selected")?.clone();
    finish(
        inputs,
        input_locks,
        witnesses,
        cell_deps,
        outputs,
        vec![Bytes::new(); receivers.len()],
        in_total,
        out_total,
        change_lock,
        fee_rate,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish(
    inputs: Vec<packed::CellInput>,
    input_locks: Vec<packed::Script>,
    witnesses: Vec<Bytes>,
    cell_deps: Vec<packed::CellDep>,
    mut outputs: Vec<packed::CellOutput>,
    mut outputs_data: Vec<Bytes>,
    in_total: u64,
    out_total: u64,
    change_lock: packed::Script,
    fee_rate: u64,
) -> Result<Plan> {
    let change = packed::CellOutput::new_builder()
        .capacity(0u64)
        .lock(change_lock)
        .build();
    let change_min = min_capacity(&change, 0);
    outputs.push(change);
    outputs_data.push(Bytes::new());
    let build = |outputs: &[packed::CellOutput]| {
        TransactionBuilder::default()
            .inputs(inputs.clone())
            .outputs(outputs.to_vec())
            .outputs_data(outputs_data.iter().map(|d| d.pack()).collect::<Vec<_>>())
            .cell_deps(cell_deps.clone())
            .witnesses(witnesses.iter().map(|w| w.pack()).collect::<Vec<_>>())
            .build()
    };
    // Placeholders have the final witness size, so the fee is exact before signing.
    let fee = fee_for(&build(&outputs), fee_rate);
    let available = in_total.checked_sub(out_total + fee).with_context(|| {
        format!(
            "not enough funds: inputs {} CKB, outputs {} CKB, fee {} CKB",
            format_ckb(in_total),
            format_ckb(out_total),
            format_ckb(fee)
        )
    })?;
    if available < change_min {
        bail!(
            "change of {} CKB is below the {} CKB cell minimum; add funds or change amounts",
            format_ckb(available),
            format_ckb(change_min)
        );
    }
    let last = outputs.len() - 1;
    outputs[last] = outputs[last]
        .clone()
        .as_builder()
        .capacity(available)
        .build();
    let tx = build(&outputs);
    Ok(Plan { tx, input_locks })
}

/// Type ID args for the first output: blake2b(first input || output index as u64 LE).
fn type_id_args(first_input: &packed::CellInput, output_index: u64) -> [u8; 32] {
    let mut h = ckb_hash::new_blake2b();
    h.update(first_input.as_slice());
    h.update(&output_index.to_le_bytes());
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// Deploy (or upgrade) the lock code in output 0 with a Type ID type script.
pub fn build_deploy(
    chain: &Chain,
    payer: &Signer,
    code: &[u8],
    reclaim: &[String],
    upgrade: Option<&str>,
    fee_rate: u64,
) -> Result<Plan> {
    let payer_lock = payer.lock_script(None)?;
    let mut inputs = Vec::new();
    let mut input_locks = Vec::new();
    let mut in_total = 0u64;
    let mut type_script: Option<packed::Script> = None;

    // An upgrade spends the old code cell first and keeps its type script.
    if let Some(op) = upgrade {
        let cell = chain.live_cell(&parse_out_point(op)?)?;
        if cell.output.lock() != payer_lock {
            bail!("the code cell is not owned by the payer key");
        }
        type_script = Some(
            cell.output
                .type_()
                .to_opt()
                .context("code cell has no type script")?,
        );
        in_total += Unpack::<u64>::unpack(&cell.output.capacity());
        inputs.push(
            packed::CellInput::new_builder()
                .previous_output(cell.out_point)
                .build(),
        );
        input_locks.push(payer_lock.clone());
    }
    for op in reclaim {
        let cell = chain.live_cell(&parse_out_point(op)?)?;
        if cell.output.lock() != payer_lock {
            bail!("reclaim cell {op} is not owned by the payer key");
        }
        in_total += Unpack::<u64>::unpack(&cell.output.capacity());
        inputs.push(
            packed::CellInput::new_builder()
                .previous_output(cell.out_point)
                .build(),
        );
        input_locks.push(payer_lock.clone());
    }

    let placeholder_type = packed::Script::new_builder()
        .code_hash(TYPE_ID_CODE_HASH.pack())
        .hash_type(ScriptHashType::Type)
        .args(Bytes::from(vec![0u8; 32]).pack())
        .build();
    let probe = packed::CellOutput::new_builder()
        .lock(payer_lock.clone())
        .type_(Some(type_script.clone().unwrap_or(placeholder_type)).pack())
        .build();
    let code_capacity = min_capacity(&probe, code.len());

    // Add plain payer cells until the code cell, change, and fee are covered.
    for c in chain.plain_cells(&payer_lock)? {
        if in_total >= code_capacity + 100 * ONE_CKB {
            break;
        }
        if inputs
            .iter()
            .any(|i: &packed::CellInput| i.previous_output() == c.out_point)
        {
            continue;
        }
        in_total += Unpack::<u64>::unpack(&c.output.capacity());
        inputs.push(
            packed::CellInput::new_builder()
                .previous_output(c.out_point)
                .build(),
        );
        input_locks.push(payer_lock.clone());
    }
    let first_input = inputs.first().context("payer has no cells")?.clone();

    let type_script = match type_script {
        Some(t) => t,
        None => packed::Script::new_builder()
            .code_hash(TYPE_ID_CODE_HASH.pack())
            .hash_type(ScriptHashType::Type)
            .args(Bytes::copy_from_slice(&type_id_args(&first_input, 0)).pack())
            .build(),
    };
    let code_output = packed::CellOutput::new_builder()
        .capacity(code_capacity)
        .lock(payer_lock.clone())
        .type_(Some(type_script).pack())
        .build();

    let mut witnesses = vec![placeholder(SECP_WITNESS_LOCK_LEN)];
    witnesses.resize(inputs.len(), Bytes::new());
    finish(
        inputs,
        input_locks,
        witnesses,
        vec![secp_dep()?],
        vec![code_output],
        vec![Bytes::copy_from_slice(code)],
        in_total,
        code_capacity,
        payer_lock,
        fee_rate,
    )
}

/// The deployment record for a committed deploy plan.
pub fn deployment_record(plan: &Plan, code: &[u8]) -> Result<Deployment> {
    let out = plan.tx.outputs().get(0).context("no output 0")?;
    let type_script = out
        .type_()
        .to_opt()
        .context("output 0 has no type script")?;
    Ok(Deployment {
        network: "testnet".into(),
        code_hash: format!("0x{}", hex(type_script.calc_script_hash().as_slice())),
        hash_type: "type".into(),
        tx_hash: plan.hash_hex(),
        index: 0,
        type_id_args: format!("0x{}", hex(type_script.args().raw_data().as_ref())),
        data_hash: format!("0x{}", hex(&ckb_hash::blake2b_256(code))),
        binary_size: code.len(),
    })
}
