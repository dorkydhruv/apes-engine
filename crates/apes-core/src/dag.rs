//! Resolved acyclic execution DAG, sequencing receipts, and parallel wave/lane exports.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{ApesError, ApesResult};
use crate::primitives::{DenseTxIndex, SenderId, TxId};
use crate::reason::{AbortReason, OrderingReason};

/// Why an edge exists in the resolved DAG.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DagEdgeKind {
    /// Every app with a stake in both transactions agrees on this order.
    UnanimousPreference,
    /// Order added while breaking a preference cycle.
    CycleResolvedFallback,
    /// Mandatory same-sender sequential nonce edge (MIP 605 §3.3.3).
    Nonce,
    /// Declaring transactions run before wildcard/legacy transactions.
    WildcardBarrier,
}

/// Directed edge `from -> to`: `from` must execute before `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DagEdge {
    pub from: DenseTxIndex,
    pub to: DenseTxIndex,
    pub kind: DagEdgeKind,
}

/// Structured BAM-grade sequencing audit trail explaining why a transaction landed at its
/// final `execution_rank`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SequencingProvenance {
    /// Placed by surviving unanimous application preferences.
    Unanimous,
    /// Placed by canonical `(priority_fee, tx_index, tx_id)` tie-breaker.
    FeeTieBreak,
    /// Demoted while breaking cyclic component `scc_id` (canonicalized `0..sccs_detected`),
    /// triggered by cycle-demotion victim `blame_tx`.
    CycleDemoted { scc_id: u32, blame_tx: TxId },
    /// Explicit wildcard/legacy transaction deferred to the post-declaring tail.
    Wildcard,
    /// Declaring transaction whose unanimity links were pruned and execution deferred
    /// because its same-sender nonce predecessor `wildcard_predecessor` was a wildcard
    /// (MIP 605 §3.3.4).
    WildcardDeferred { wildcard_predecessor: TxId },
}

impl SequencingProvenance {
    /// 3-bit primary provenance tag (`0..=4`) packed into bits `0..=2` of `status_byte`.
    pub const fn tag_3bit(&self) -> u8 {
        match self {
            Self::Unanimous => 0,
            Self::FeeTieBreak => 1,
            Self::CycleDemoted { .. } => 2,
            Self::Wildcard => 3,
            Self::WildcardDeferred { .. } => 4,
        }
    }
}

/// Decoded view of the 1-byte EVM sequencing receipt status word (`TxSequencingReceipt::status_byte`).
///
/// Wire layout (`u8`):
/// - bits `0..=2`: 3-bit provenance tag (`0 = Unanimous`, `1 = FeeTieBreak`, `2 = CycleDemoted`,
///   `3 = Wildcard`, `4 = WildcardDeferred`)
/// - bit  `3`: `displaced_below_default_order` (`execution_rank > default_rank`)
/// - bits `4..=7`: 4-bit saturating cycle tag (`(scc_id + 1).min(15)` when `CycleDemoted`, else `0`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedReceiptStatusByte {
    pub provenance_tag: u8,
    pub displaced_below_default_order: bool,
    pub scc_nibble: u8,
}

impl DecodedReceiptStatusByte {
    pub const fn encode(
        provenance: &SequencingProvenance,
        displaced_below_default_order: bool,
    ) -> u8 {
        let tag = provenance.tag_3bit() & 0x07;
        let disp = if displaced_below_default_order {
            0x08
        } else {
            0x00
        };
        let nibble = match provenance {
            SequencingProvenance::CycleDemoted { scc_id, .. } => {
                let s = scc_id.saturating_add(1);
                if s > 15 { 15u8 } else { s as u8 }
            }
            _ => 0u8,
        };
        tag | disp | (nibble << 4)
    }

    pub const fn decode(byte: u8) -> Self {
        Self {
            provenance_tag: byte & 0x07,
            displaced_below_default_order: (byte & 0x08) != 0,
            scc_nibble: byte >> 4,
        }
    }
}

/// Per-transaction sequencing receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxSequencingReceipt {
    pub tx_id: TxId,
    /// 0-based position in `ResolvedDag::execution_order`.
    pub execution_rank: u32,
    pub reason: OrderingReason,
    /// Structured provenance (`CycleDemoted { scc_id, blame_tx }`, `WildcardDeferred`, etc.).
    pub provenance: SequencingProvenance,
    /// Compact 1-byte wire status word suitable for EVM transaction receipts.
    pub status_byte: u8,
    pub demotion_count: u32,
    /// Parallel execution wave (0 when lanes are not partitioned).
    pub wave: u32,
    /// Assigned lane, if lane partitioning is enabled.
    pub lane: Option<u32>,
}

/// A transaction dropped by its demotion guardrail or a missing/aborted nonce predecessor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortedTx {
    pub tx_id: TxId,
    pub reason: AbortReason,
}

/// A transaction whose expected contiguous account nonce predecessor was missing from the
/// active slot batch (e.g., delayed or dropped across Cadence concurrent proposers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceGapTx {
    pub tx_id: TxId,
    pub sender: SenderId,
    pub expected_nonce: u64,
    pub actual_nonce: u64,
}

/// A transaction carrying an already-executed account nonce (`actual_nonce < min_valid_nonce`)
/// proposed by a lagging Cadence proposer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleNonceTx {
    pub tx_id: TxId,
    pub sender: SenderId,
    pub min_valid_nonce: u64,
    pub actual_nonce: u64,
}

/// Output of one sequencing run.
///
/// `nodes` is indexed by `DenseTxIndex`. Every node is either executed (it appears in
/// `execution_order` and `receipts`) or aborted, never both.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDag {
    pub nodes: Vec<TxId>,
    pub edges: Vec<DagEdge>,
    pub execution_order: Vec<TxId>,
    /// Receipts aligned with `execution_order` (`receipts[i].execution_rank == i`).
    pub receipts: Vec<TxSequencingReceipt>,
    pub aborted: Vec<AbortedTx>,
    /// Transactions with detected intra-batch or cross-slot base-nonce gaps (`actual > expected`).
    #[serde(default)]
    pub nonce_gaps: Vec<NonceGapTx>,
    /// Transactions with stale nonces below known on-chain `base_nonces` (`actual < min_valid`).
    #[serde(default)]
    pub stale_nonces: Vec<StaleNonceTx>,
    /// Non-conflicting execution waves; empty when lanes are not partitioned.
    pub waves: Vec<Vec<TxId>>,
    /// Lanes of transactions; empty when lanes are not partitioned.
    pub lanes: Vec<Vec<TxId>>,
    pub sccs_detected: usize,
    pub demotions_applied: usize,
    /// Number of residual cyclic components collapsed directly to Default Order when
    /// `EngineConfig::max_demotions_per_block` was reached (`0` when uncapped or below cap).
    #[serde(default)]
    pub sccs_fallback_collapsed: usize,
}

fn invariant(msg: impl Into<String>) -> ApesError {
    ApesError::DagInvariant(msg.into())
}

fn to_u32(n: usize, what: &str) -> ApesResult<u32> {
    u32::try_from(n).map_err(|_| invariant(format!("{what} {n} exceeds u32")))
}

impl ResolvedDag {
    /// Checks the structural invariants every resolver must uphold.
    ///
    /// Meant for tests, simulations, and debug assertions. Runs in `O((N + E) log N)`.
    pub fn check_invariants(&self) -> ApesResult<()> {
        let n = self.nodes.len();
        let mut node_set: BTreeSet<&TxId> = BTreeSet::new();
        for id in &self.nodes {
            if !node_set.insert(id) {
                return Err(invariant(format!("duplicate node {id}")));
            }
        }

        // Executed and aborted transactions partition the nodes.
        let mut rank: BTreeMap<&TxId, u32> = BTreeMap::new();
        for (i, id) in self.execution_order.iter().enumerate() {
            if !node_set.contains(id) {
                return Err(invariant(format!("executed tx {id} is not a node")));
            }
            if rank.insert(id, to_u32(i, "rank")?).is_some() {
                return Err(invariant(format!("tx {id} executed twice")));
            }
        }
        for a in &self.aborted {
            if !node_set.contains(&a.tx_id) {
                return Err(invariant(format!("aborted tx {} is not a node", a.tx_id)));
            }
            if rank.contains_key(&a.tx_id) {
                return Err(invariant(format!(
                    "tx {} both executed and aborted",
                    a.tx_id
                )));
            }
        }
        let aborted_unique: BTreeSet<&TxId> = self.aborted.iter().map(|a| &a.tx_id).collect();
        if aborted_unique.len() != self.aborted.len() {
            return Err(invariant("duplicate aborted tx"));
        }
        if rank.len() + aborted_unique.len() != n {
            return Err(invariant("executed + aborted does not cover every node"));
        }

        // Receipts line up with execution order.
        if self.receipts.len() != self.execution_order.len() {
            return Err(invariant(
                "receipt count differs from execution order length",
            ));
        }
        for (i, (r, id)) in self.receipts.iter().zip(&self.execution_order).enumerate() {
            if &r.tx_id != id || r.execution_rank != to_u32(i, "rank")? {
                return Err(invariant(format!(
                    "receipt {i} misaligned with execution order"
                )));
            }
            if (r.reason == OrderingReason::CycleDemoted) != (r.demotion_count > 0) {
                return Err(invariant(format!(
                    "receipt {i} reason {:?} inconsistent with demotion_count {}",
                    r.reason, r.demotion_count
                )));
            }
            if matches!(r.provenance, SequencingProvenance::CycleDemoted { .. })
                != (r.demotion_count > 0)
            {
                return Err(invariant(format!(
                    "receipt {i} provenance {:?} inconsistent with demotion_count {}",
                    r.provenance, r.demotion_count
                )));
            }
            let decoded = DecodedReceiptStatusByte::decode(r.status_byte);
            if decoded.provenance_tag != r.provenance.tag_3bit() {
                return Err(invariant(format!(
                    "receipt {i} status_byte 0x{:02x} tag {} mismatches provenance {:?}",
                    r.status_byte, decoded.provenance_tag, r.provenance
                )));
            }
            if let SequencingProvenance::CycleDemoted { blame_tx, .. } = &r.provenance
                && !node_set.contains(blame_tx)
            {
                return Err(invariant(format!(
                    "receipt {i} references unknown blame_tx {blame_tx}"
                )));
            }
            if let SequencingProvenance::WildcardDeferred {
                wildcard_predecessor,
            } = &r.provenance
                && !node_set.contains(wildcard_predecessor)
            {
                return Err(invariant(format!(
                    "receipt {i} references unknown wildcard_predecessor {wildcard_predecessor}"
                )));
            }
            if let Some(lane) = r.lane
                && lane as usize >= self.lanes.len()
            {
                return Err(invariant(format!(
                    "receipt {i} references missing lane {lane}"
                )));
            }
        }

        // Edges are in-bounds, non-self, acyclic across all nodes, and respected by
        // the execution order and waves.
        let wave_of: BTreeMap<&TxId, u32> =
            self.receipts.iter().map(|r| (&r.tx_id, r.wave)).collect();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut indeg: Vec<u32> = vec![0; n];
        for e in &self.edges {
            let (u, v) = (e.from.as_usize(), e.to.as_usize());
            let (Some(from), Some(to)) = (self.nodes.get(u), self.nodes.get(v)) else {
                return Err(invariant(format!("edge {e:?} out of bounds for {n} nodes")));
            };
            if e.from == e.to {
                return Err(invariant(format!("self-loop edge {e:?}")));
            }
            if e.kind == DagEdgeKind::Nonce
                && aborted_unique.contains(from)
                && rank.contains_key(to)
            {
                return Err(invariant(format!(
                    "nonce edge {from} -> {to} executes successor after aborted predecessor"
                )));
            }
            adj[u].push(v);
            indeg[v] += 1;
            if let (Some(rf), Some(rt)) = (rank.get(from), rank.get(to)) {
                if rf >= rt {
                    return Err(invariant(format!(
                        "edge {from} -> {to} violates execution order"
                    )));
                }
                if !self.waves.is_empty() && wave_of.get(from) >= wave_of.get(to) {
                    return Err(invariant(format!(
                        "edge {from} -> {to} within or against waves"
                    )));
                }
            }
        }

        // Verify global acyclicity of `edges` (even across aborted nodes).
        let mut queue: Vec<usize> = indeg
            .iter()
            .enumerate()
            .filter_map(|(i, &d)| (d == 0).then_some(i))
            .collect();
        let mut visited = 0usize;
        while let Some(u) = queue.pop() {
            visited += 1;
            for &v in &adj[u] {
                indeg[v] -= 1;
                if indeg[v] == 0 {
                    queue.push(v);
                }
            }
        }
        if visited != n {
            return Err(invariant("edges contain a cycle"));
        }

        // Tracked nonce-gap entries must reference distinct nodes in `self.nodes`.
        let mut gap_ids: BTreeSet<&TxId> = BTreeSet::new();
        for g in &self.nonce_gaps {
            if !node_set.contains(&g.tx_id) {
                return Err(invariant(format!("nonce_gap tx {} is not a node", g.tx_id)));
            }
            if !gap_ids.insert(&g.tx_id) {
                return Err(invariant(format!(
                    "duplicate nonce_gap entry for {}",
                    g.tx_id
                )));
            }
            if g.expected_nonce >= g.actual_nonce {
                return Err(invariant(format!(
                    "nonce_gap tx {} must have expected ({}) < actual ({})",
                    g.tx_id, g.expected_nonce, g.actual_nonce
                )));
            }
        }

        let mut stale_ids: BTreeSet<&TxId> = BTreeSet::new();
        for s in &self.stale_nonces {
            if !node_set.contains(&s.tx_id) {
                return Err(invariant(format!(
                    "stale_nonce tx {} is not a node",
                    s.tx_id
                )));
            }
            if !stale_ids.insert(&s.tx_id) {
                return Err(invariant(format!(
                    "duplicate stale_nonce entry for {}",
                    s.tx_id
                )));
            }
            if gap_ids.contains(&s.tx_id) {
                return Err(invariant(format!(
                    "tx {} classified as both nonce_gap and stale_nonce",
                    s.tx_id
                )));
            }
            if s.actual_nonce >= s.min_valid_nonce {
                return Err(invariant(format!(
                    "stale_nonce tx {} must have actual ({}) < min_valid ({})",
                    s.tx_id, s.actual_nonce, s.min_valid_nonce
                )));
            }
        }

        // When waves are exported, they contain exactly the executed transactions.
        if !self.waves.is_empty() {
            let mut in_waves: BTreeSet<&TxId> = BTreeSet::new();
            for (w, wave) in self.waves.iter().enumerate() {
                let w = to_u32(w, "wave")?;
                for id in wave {
                    if !in_waves.insert(id) || wave_of.get(id) != Some(&w) {
                        return Err(invariant(format!("tx {id} misplaced in wave {w}")));
                    }
                }
            }
            if in_waves.len() != rank.len() {
                return Err(invariant("waves do not cover every executed tx"));
            }
        }

        // When lanes are exported, they partition executed transactions in strictly
        // increasing execution rank (and wave, when waves are exported).
        if !self.lanes.is_empty() {
            let lane_of: BTreeMap<&TxId, Option<u32>> =
                self.receipts.iter().map(|r| (&r.tx_id, r.lane)).collect();
            let mut in_lanes: BTreeSet<&TxId> = BTreeSet::new();
            for (l, lane) in self.lanes.iter().enumerate() {
                let l = to_u32(l, "lane")?;
                let mut prev_rank: Option<u32> = None;
                let mut prev_wave: Option<u32> = None;
                for id in lane {
                    if !in_lanes.insert(id) || lane_of.get(id).copied().flatten() != Some(l) {
                        return Err(invariant(format!("tx {id} misplaced in lane {l}")));
                    }
                    let Some(&r) = rank.get(id) else {
                        return Err(invariant(format!("non-executed tx {id} in lane {l}")));
                    };
                    if let Some(pr) = prev_rank
                        && pr >= r
                    {
                        return Err(invariant(format!(
                            "lane {l} not strictly ordered by execution rank"
                        )));
                    }
                    prev_rank = Some(r);
                    if !self.waves.is_empty()
                        && let Some(&w) = wave_of.get(id)
                    {
                        if let Some(pw) = prev_wave
                            && pw >= w
                        {
                            return Err(invariant(format!(
                                "lane {l} executes two txs in same or earlier wave"
                            )));
                        }
                        prev_wave = Some(w);
                    }
                }
            }
            if in_lanes.len() != rank.len() {
                return Err(invariant("lanes do not cover every executed tx"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u64) -> TxId {
        TxId::from_u64(n)
    }

    fn receipt(n: u64, rank: u32, wave: u32) -> TxSequencingReceipt {
        let provenance = SequencingProvenance::Unanimous;
        let status_byte = DecodedReceiptStatusByte::encode(&provenance, false);
        TxSequencingReceipt {
            tx_id: id(n),
            execution_rank: rank,
            reason: OrderingReason::Unanimous,
            provenance,
            status_byte,
            demotion_count: 0,
            wave,
            lane: None,
        }
    }

    fn sample() -> ResolvedDag {
        ResolvedDag {
            nodes: vec![id(0), id(1), id(2)],
            edges: vec![DagEdge {
                from: DenseTxIndex(0),
                to: DenseTxIndex(1),
                kind: DagEdgeKind::UnanimousPreference,
            }],
            execution_order: vec![id(0), id(1)],
            receipts: vec![receipt(0, 0, 0), receipt(1, 1, 1)],
            aborted: vec![AbortedTx {
                tx_id: id(2),
                reason: AbortReason::AbortedOnCycleDemotion { demotion_count: 1 },
            }],
            nonce_gaps: vec![],
            stale_nonces: vec![],
            waves: vec![vec![id(0)], vec![id(1)]],
            lanes: vec![],
            sccs_detected: 1,
            demotions_applied: 1,
            sccs_fallback_collapsed: 0,
        }
    }

    #[test]
    fn valid_dag_passes() {
        assert_eq!(sample().check_invariants(), Ok(()));
        assert_eq!(ResolvedDag::default().check_invariants(), Ok(()));
    }

    #[test]
    fn detects_order_violation() {
        let mut d = sample();
        d.edges[0] = DagEdge {
            from: DenseTxIndex(1),
            to: DenseTxIndex(0),
            kind: DagEdgeKind::UnanimousPreference,
        };
        assert!(d.check_invariants().is_err());
    }

    #[test]
    fn detects_same_wave_conflict() {
        let mut d = sample();
        d.receipts[1].wave = 0;
        d.waves = vec![vec![id(0), id(1)]];
        assert!(d.check_invariants().is_err());
    }

    #[test]
    fn detects_uncovered_node() {
        let mut d = sample();
        d.aborted.clear();
        assert!(d.check_invariants().is_err());
    }

    #[test]
    fn detects_out_of_bounds_edge() {
        let mut d = sample();
        d.edges[0].to = DenseTxIndex(10);
        assert!(d.check_invariants().is_err());
    }

    #[test]
    fn json_round_trip() -> Result<(), serde_json::Error> {
        let d = sample();
        let json = serde_json::to_string(&d)?;
        assert_eq!(serde_json::from_str::<ResolvedDag>(&json)?, d);
        Ok(())
    }
}
