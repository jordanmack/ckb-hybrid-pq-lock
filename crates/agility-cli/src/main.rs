//! `agility`: keys, addresses, balances, signing, sending, and dry runs for
//! the ckb-agility hybrid lock (HAETAE-5 + QR-UOV) on CKB testnet.
//!
//! Transactions are planned as JSON files (`build-*`), signed in place
//! (`sign`), then checked (`dry-run`) or broadcast (`send`).
mod chain;
mod tx;

use agility_lock_core::signer::HybridKey;
use anyhow::{Context, Result, bail};
use chain::Chain;
use clap::{Parser, Subcommand};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use tx::{Deployment, Plan};

pub const DEFAULT_RPC: &str = "https://testnet.ckb.dev/";

#[derive(Parser)]
#[command(name = "agility", about = "ckb-agility hybrid lock tool (CKB testnet)")]
struct Cli {
    /// CKB node RPC URL (public testnet by default).
    #[arg(long, global = true, default_value = DEFAULT_RPC)]
    rpc: String,
    /// Deployment record of the hybrid lock (code hash, hash type, cell dep).
    #[arg(long, global = true, default_value = "deployment/hybrid-lock.json")]
    deployment: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a hybrid key file (mode 600). Prints the lock args.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the testnet address of a hybrid key file or a secp256k1 key file.
    Address {
        #[arg(long)]
        key: PathBuf,
        /// Treat `key` as a secp256k1 private key (hex) instead of a hybrid key.
        #[arg(long)]
        secp: bool,
    },
    /// Print the live capacity of an address (CKB), from the node indexer.
    Balance { address: String },
    /// Plan a transfer: spend cells of the `--from` keys and pay `--to`.
    BuildTransfer {
        /// Key files to spend from, as `hybrid:PATH` or `secp:PATH`.
        #[arg(long = "from", required = true)]
        from: Vec<String>,
        /// Receivers, as `ADDRESS:CKB`.
        #[arg(long = "to", required = true)]
        to: Vec<String>,
        /// Cap on cells taken from the last `--from` key (0 = as needed).
        #[arg(long, default_value_t = 0)]
        max_cells: usize,
        /// Cells taken from each `--from` key (more from the last key if short).
        #[arg(long, default_value_t = 1)]
        min_cells: usize,
        /// Fee rate in shannons per 1000 bytes. Change goes to the first `--from` key.
        #[arg(long, default_value_t = 1000)]
        fee_rate: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Plan a hybrid lock code deployment or upgrade with a Type ID type script.
    BuildDeploy {
        /// Contract binary.
        #[arg(long)]
        binary: PathBuf,
        /// secp256k1 key file that pays and owns the code cell.
        #[arg(long)]
        payer: PathBuf,
        /// Extra input to spend and reclaim, as `TX_HASH:INDEX` (owned by the payer).
        #[arg(long)]
        reclaim: Vec<String>,
        /// Upgrade: the current code cell, as `TX_HASH:INDEX`.
        #[arg(long)]
        upgrade: Option<String>,
        #[arg(long, default_value_t = 1000)]
        fee_rate: u64,
        #[arg(long)]
        out: PathBuf,
        /// Where to write the deployment record for the new code cell.
        #[arg(long)]
        record: PathBuf,
    },
    /// Sign every input group of a planned transaction with the given keys.
    Sign {
        #[arg(long)]
        tx: PathBuf,
        /// Key files, as `hybrid:PATH` or `secp:PATH`.
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
    },
    /// Ask the node to verify the transaction without broadcasting it
    /// (`test_tx_pool_accept`). Prints cycles and fee, or the node's error.
    DryRun {
        #[arg(long)]
        tx: PathBuf,
    },
    /// Broadcast a signed transaction and optionally wait for commitment.
    Send {
        #[arg(long)]
        tx: PathBuf,
        #[arg(long)]
        wait: bool,
    },
    /// Write a tampered copy of a signed transaction (for rejected-attempt demos).
    Tamper {
        #[arg(long)]
        tx: PathBuf,
        /// One of: haetae-sig, qruov-sig, pubkey, output-capacity.
        #[arg(long)]
        what: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Show the status and cycles of a transaction on chain.
    Status { hash: String },
}

pub fn read_key(spec: &str) -> Result<tx::Signer> {
    let (kind, path) = spec
        .split_once(':')
        .with_context(|| format!("key must be hybrid:PATH or secp:PATH, got {spec}"))?;
    let bytes = fs::read(path).with_context(|| format!("read key {path}"))?;
    match kind {
        "hybrid" => Ok(tx::Signer::Hybrid(Box::new(
            HybridKey::from_key_file(&bytes).map_err(|e| anyhow::anyhow!("{path}: {e}"))?,
        ))),
        "secp" => {
            let text = String::from_utf8(bytes)?;
            let hex = text.trim().trim_start_matches("0x");
            let raw: [u8; 32] = decode_hex(hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("{path}: secp256k1 key must be 32 bytes"))?;
            Ok(tx::Signer::Secp(ckb_crypto::secp::Privkey::from_slice(
                &raw,
            )))
        }
        _ => bail!("unknown key kind {kind}"),
    }
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim_start_matches("0x");
    if !s.len().is_multiple_of(2) {
        bail!("odd hex length");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(Into::into))
        .collect()
}

fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {} (refusing to overwrite)", path.display()))?;
    f.write_all(bytes)?;
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen { out } => {
            let key = HybridKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
            write_secret(&out, &key.to_key_file())?;
            println!("key file: {}", out.display());
            println!("lock args: 0x{}", hex(&key.args()));
        }
        Cmd::Address { key, secp } => {
            let spec = format!("{}:{}", if secp { "secp" } else { "hybrid" }, key.display());
            let signer = read_key(&spec)?;
            let dep = if secp {
                None
            } else {
                Some(Deployment::load(&cli.deployment)?)
            };
            let lock = signer.lock_script(dep.as_ref())?;
            println!("{}", tx::address_of(&lock));
            println!("lock args: 0x{}", hex(lock.args().raw_data().as_ref()));
        }
        Cmd::Balance { address } => {
            let chain = Chain::new(&cli.rpc);
            let lock = tx::parse_address(&address)?;
            let shannons = chain.capacity_of(&lock)?;
            println!("{} CKB ({} shannons)", format_ckb(shannons), shannons);
        }
        Cmd::BuildTransfer {
            from,
            to,
            max_cells,
            min_cells,
            fee_rate,
            out,
        } => {
            let chain = Chain::new(&cli.rpc);
            let dep = Deployment::load(&cli.deployment).ok();
            let signers = from
                .iter()
                .map(|s| read_key(s))
                .collect::<Result<Vec<_>>>()?;
            let receivers = to
                .iter()
                .map(|s| tx::parse_receiver(s))
                .collect::<Result<Vec<_>>>()?;
            let plan = tx::build_transfer(
                &chain,
                dep.as_ref(),
                &signers,
                &receivers,
                tx::CellPick {
                    min: min_cells,
                    max: max_cells,
                },
                fee_rate,
            )?;
            plan.save(&out)?;
            plan.print_summary();
        }
        Cmd::BuildDeploy {
            binary,
            payer,
            reclaim,
            upgrade,
            fee_rate,
            out,
            record,
        } => {
            let chain = Chain::new(&cli.rpc);
            let payer = read_key(&format!("secp:{}", payer.display()))?;
            let code = fs::read(&binary)?;
            let plan = tx::build_deploy(
                &chain,
                &payer,
                &code,
                &reclaim,
                upgrade.as_deref(),
                fee_rate,
            )?;
            plan.save(&out)?;
            plan.print_summary();
            // The tx hash does not depend on witnesses, so the record is final now.
            let rec = tx::deployment_record(&plan, &code)?;
            fs::write(&record, serde_json::to_string_pretty(&rec)? + "\n")?;
            println!(
                "deployment record: {} (code hash {})",
                record.display(),
                rec.code_hash
            );
        }
        Cmd::Sign { tx, keys } => {
            let mut plan = Plan::load(&tx)?;
            let dep = Deployment::load(&cli.deployment).ok();
            let signers = keys
                .iter()
                .map(|s| read_key(s))
                .collect::<Result<Vec<_>>>()?;
            plan.sign(&signers, dep.as_ref())?;
            plan.save(&tx)?;
            println!("signed {} (tx hash {})", tx.display(), plan.hash_hex());
        }
        Cmd::DryRun { tx } => {
            let chain = Chain::new(&cli.rpc);
            let plan = Plan::load(&tx)?;
            match chain.dry_run(&plan.tx) {
                Ok((cycles, fee)) => {
                    println!("ACCEPTED (not broadcast) tx {}", plan.hash_hex());
                    println!("cycles: {cycles}");
                    println!("fee: {} CKB", format_ckb(fee));
                }
                Err(e) => {
                    println!("REJECTED tx {}", plan.hash_hex());
                    println!("node error: {e}");
                    std::process::exit(2);
                }
            }
        }
        Cmd::Send { tx, wait } => {
            let chain = Chain::new(&cli.rpc);
            let plan = Plan::load(&tx)?;
            let hash = chain.send(&plan.tx)?;
            println!("sent tx {hash}");
            if wait {
                let block = chain.wait_committed(&hash)?;
                println!("committed in block {block}");
            }
        }
        Cmd::Tamper { tx, what, out } => {
            let mut plan = Plan::load(&tx)?;
            plan.tamper(&what)?;
            plan.save(&out)?;
            println!(
                "tampered ({what}) copy: {} (tx hash {})",
                out.display(),
                plan.hash_hex()
            );
        }
        Cmd::Status { hash } => {
            let chain = Chain::new(&cli.rpc);
            let (status, block, cycles) = chain.status(&hash)?;
            println!("status: {status}");
            if let Some(b) = block {
                println!("block: {b}");
            }
            if let Some(c) = cycles {
                println!("cycles: {c}");
            }
        }
    }
    Ok(())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn format_ckb(shannons: u64) -> String {
    format!("{}.{:08}", shannons / 100_000_000, shannons % 100_000_000)
}
