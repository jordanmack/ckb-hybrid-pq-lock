//! Node access through the ckb-sdk RPC client.
use anyhow::{Context, Result, bail};
use ckb_jsonrpc_types::{OutPoint as JsonOutPoint, Status, Uint32};
use ckb_sdk::rpc::CkbRpcClient;
use ckb_sdk::rpc::ckb_indexer::{Order, ScriptType, SearchKey};
use ckb_types::{H256, core::TransactionView, packed};
use std::time::{Duration, Instant};

pub struct Chain {
    rpc: CkbRpcClient,
}

/// A live cell (data is not needed by the callers).
pub struct LiveCell {
    pub out_point: packed::OutPoint,
    pub output: packed::CellOutput,
}

impl Chain {
    pub fn new(url: &str) -> Self {
        Chain {
            rpc: CkbRpcClient::new(url),
        }
    }

    fn key(lock: &packed::Script) -> SearchKey {
        SearchKey {
            script: lock.clone().into(),
            script_type: ScriptType::Lock,
            script_search_mode: Some(ckb_sdk::rpc::ckb_indexer::SearchMode::Exact),
            filter: None,
            with_data: Some(true),
            group_by_transaction: None,
        }
    }

    pub fn capacity_of(&self, lock: &packed::Script) -> Result<u64> {
        let r = self
            .rpc
            .get_cells_capacity(Self::key(lock))
            .context("get_cells_capacity")?;
        Ok(r.map(|c| c.capacity.value()).unwrap_or(0))
    }

    /// Live cells of `lock` that have no type script and no data (plain CKB).
    pub fn plain_cells(&self, lock: &packed::Script) -> Result<Vec<LiveCell>> {
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let page = self
                .rpc
                .get_cells(Self::key(lock), Order::Asc, Uint32::from(100u32), after)
                .context("get_cells")?;
            for c in &page.objects {
                let output: packed::CellOutput = c.output.clone().into();
                let data = c
                    .output_data
                    .clone()
                    .map(|d| d.into_bytes().to_vec())
                    .unwrap_or_default();
                if output.type_().is_none() && data.is_empty() {
                    out.push(LiveCell {
                        out_point: c.out_point.clone().into(),
                        output,
                    });
                }
            }
            if page.objects.len() < 100 {
                break;
            }
            after = Some(page.last_cursor);
        }
        Ok(out)
    }

    pub fn live_cell(&self, out_point: &packed::OutPoint) -> Result<LiveCell> {
        let r = self
            .rpc
            .get_live_cell(JsonOutPoint::from(out_point.clone()), false)
            .context("get_live_cell")?;
        if r.status != "live" {
            bail!("cell is not live (status {})", r.status);
        }
        let cell = r.cell.context("live cell without body")?;
        Ok(LiveCell {
            out_point: out_point.clone(),
            output: cell.output.into(),
        })
    }

    /// Run the node's full pool checks without broadcasting. Returns (cycles, fee).
    pub fn dry_run(&self, tx: &TransactionView) -> Result<(u64, u64)> {
        let r = self
            .rpc
            .test_tx_pool_accept(tx.data().into(), None)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok((r.cycles.value(), r.fee.value()))
    }

    pub fn send(&self, tx: &TransactionView) -> Result<H256> {
        self.rpc
            .send_transaction(tx.data().into(), None)
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    pub fn status(&self, hash: &str) -> Result<(String, Option<u64>, Option<u64>)> {
        let h: H256 = hash.trim_start_matches("0x").parse().context("tx hash")?;
        let r = self.rpc.get_transaction(h).context("get_transaction")?;
        let Some(r) = r else {
            return Ok(("unknown".into(), None, None));
        };
        let status = match r.tx_status.status {
            Status::Pending => "pending",
            Status::Proposed => "proposed",
            Status::Committed => "committed",
            Status::Unknown => "unknown",
            Status::Rejected => "rejected",
        };
        let block = r.tx_status.block_number.map(|n| n.value());
        Ok((status.into(), block, r.cycles.map(|c| c.value())))
    }

    pub fn wait_committed(&self, hash: &H256) -> Result<u64> {
        let start = Instant::now();
        let hex = format!("{hash:#x}");
        loop {
            let (status, block, _) = self.status(&hex)?;
            match (status.as_str(), block) {
                ("committed", Some(b)) => return Ok(b),
                ("rejected", _) => bail!("transaction {hex} was rejected"),
                _ => {}
            }
            if start.elapsed() > Duration::from_secs(600) {
                bail!("transaction {hex} not committed after 10 minutes (status {status})");
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }
}
