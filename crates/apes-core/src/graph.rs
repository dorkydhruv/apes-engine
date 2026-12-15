//! Condensed preference graph, MIP 605 default order, Cadence nonce-gap tracking,
//! cyclic bucket shattering, and `O(in_deg + out_deg)` demotion updates.
//!
//! Boundary guarantees:
//! 1. `DagEdgeKind::Nonce` is only emitted between endpoints that both exist in the active
//!    batch; missing predecessors (intra-batch jumps or cross-slot base-nonce gaps across
//!    Cadence proposers) are recorded in `NonceInfo::nonce_gaps` without panicking.
//! 2. Only un-nonced (`nonce.is_none()`), single-declared-app, single-scored-app
//!    transactions enter twin buckets; any bucket that lands in an SCC is shattered into
//!    1-to-1 `DenseTxIndex` explicit vertices before cycle demotion runs.
//! 3. Imposed `(Y \ D) -> D` comparisons are stored as `DemotionRecord` strata barriers
//!    (never traversed by Tarjan, counted in `O(|Y|)` during Kahn completion, and exported
//!    at linear edge density).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use crate::config::{CycleResolutionPolicy, MultiOpinionFeeFloor};
use crate::dag::{DagEdge, DagEdgeKind, NonceGapTx, StaleNonceTx};
use crate::error::{ApesError, ApesResult};
use crate::interaction::InteractionDeclaration;
use crate::primitives::{AppId, CanonicalTieBreakKey, DenseTxIndex, Score, SenderId};
use crate::scoring::PreferenceRegistry;
use crate::tx::SequencedTx;

/// Dense `0..num_apps` index matching `PreferenceRegistry`'s `BTreeMap` order.
pub type AppIdx = u32;

/// Mandatory same-sender nonce constraints (MIP 605 §3.3.3), wildcard-successor flags (§3.3.4),
/// and Cadence multi-proposer nonce-gap tracking.
#[derive(Debug)]
pub struct NonceInfo {
    /// Dense sender group id for transactions carrying `Some(nonce)`, else `u32::MAX`.
    sender_group: Vec<u32>,
    /// Immediate present nonce predecessor (`prev -> tx`) in the active batch, if any.
    /// Note: when `abort_on_nonce_gap` is true, no `Nonce` edge crosses a detected gap into
    /// an aborted gap transaction's upstream or vice versa; intra-set edges only connect
    /// present transactions of the same sender.
    pub nonce_prev: Vec<Option<u32>>,
    /// Immediate present nonce successor (`tx -> next`) in the active batch, if any.
    pub nonce_next: Vec<Option<u32>>,
    /// True if `tx` is a nonce successor of a wildcard transaction present in this batch (§3.3.4).
    pub is_wildcard_successor: Vec<bool>,
    /// Upstream wildcard nonce predecessor `tx_idx` responsible for deferring this transaction, if any.
    pub wildcard_pred_tx: Vec<Option<u32>>,
    /// Per-transaction missing-predecessor info `Some((expected_nonce, actual_nonce))` (`actual > expected`).
    pub gap_for_tx: Vec<Option<(u64, u64)>>,
    /// Per-transaction stale-nonce info `Some((min_valid_nonce, actual_nonce))` (`actual < min_valid`).
    pub stale_for_tx: Vec<Option<(u64, u64)>>,
    /// Deterministic list of detected intra-batch or cross-slot base-nonce gaps.
    pub nonce_gaps: Vec<NonceGapTx>,
    /// Deterministic list of detected stale nonces below `base_nonces`.
    pub stale_nonces: Vec<StaleNonceTx>,
}

impl NonceInfo {
    pub fn build(txs: &[SequencedTx], base_nonces: &BTreeMap<SenderId, u64>) -> ApesResult<Self> {
        let n = txs.len();
        let mut sender_group = vec![u32::MAX; n];
        let mut nonce_prev = vec![None; n];
        let mut nonce_next = vec![None; n];
        let mut is_wildcard_successor = vec![false; n];
        let mut wildcard_pred_tx = vec![None; n];
        let mut gap_for_tx = vec![None; n];
        let mut stale_for_tx = vec![None; n];

        let mut by_sender: BTreeMap<&SenderId, Vec<(u64, u32)>> = BTreeMap::new();
        for (i, tx) in txs.iter().enumerate() {
            if let Some(nonce) = tx.nonce {
                let idx = u32::try_from(i).map_err(|_| ApesError::BatchTooLarge { len: n })?;
                by_sender.entry(&tx.sender).or_default().push((nonce, idx));
            }
        }

        let mut next_gid: u32 = 0;
        for (&sender, chain) in by_sender.iter_mut() {
            chain.sort_unstable_by_key(|&(nonce, _)| nonce);
            let min_valid = base_nonces.get(sender).copied();

            // Split `chain` into stale prefix (`actual < min_valid`, from lagging Cadence
            // proposers) and live suffix (`actual >= min_valid`) so stale duplicates never
            // link into or poison valid `>= min_valid` chains.
            let live_start = match min_valid {
                Some(base) => chain.partition_point(|&(nonce, _)| nonce < base),
                None => 0,
            };

            if let Some(base) = min_valid
                && live_start > 0
            {
                let stale_gid = next_gid;
                next_gid = next_gid
                    .checked_add(1)
                    .ok_or(ApesError::BatchTooLarge { len: n })?;
                let mut last_wc_stale: Option<u32> = None;
                for pos in 0..live_start {
                    let (actual_nonce, tx_idx) = chain[pos];
                    let ti = tx_idx as usize;
                    sender_group[ti] = stale_gid;
                    stale_for_tx[ti] = Some((base, actual_nonce));
                    if let Some(wc_idx) = last_wc_stale {
                        is_wildcard_successor[ti] = true;
                        wildcard_pred_tx[ti] = Some(wc_idx);
                    }
                    if txs[ti].is_wildcard() {
                        last_wc_stale = Some(tx_idx);
                    }
                    if pos > 0 {
                        let prev_idx = chain[pos - 1].1;
                        nonce_prev[ti] = Some(prev_idx);
                        nonce_next[prev_idx as usize] = Some(tx_idx);
                    }
                }
            }

            let live_slice = &chain[live_start..];
            if !live_slice.is_empty() {
                let live_gid = next_gid;
                next_gid = next_gid
                    .checked_add(1)
                    .ok_or(ApesError::BatchTooLarge { len: n })?;
                let mut last_wildcard: Option<u32> = None;
                let mut first_missing_nonce: Option<u64> = None;
                let mut expected_next: Option<u64> = min_valid;

                for (pos, &(actual_nonce, tx_idx)) in live_slice.iter().enumerate() {
                    let ti = tx_idx as usize;
                    sender_group[ti] = live_gid;

                    if let Some(missing) = first_missing_nonce {
                        gap_for_tx[ti] = Some((missing, actual_nonce));
                    } else if let Some(exp) = expected_next {
                        if actual_nonce > exp {
                            first_missing_nonce = Some(exp);
                            gap_for_tx[ti] = Some((exp, actual_nonce));
                        } else {
                            expected_next = actual_nonce.checked_add(1);
                        }
                    } else {
                        expected_next = actual_nonce.checked_add(1);
                    }

                    if let Some(wc_idx) = last_wildcard {
                        is_wildcard_successor[ti] = true;
                        wildcard_pred_tx[ti] = Some(wc_idx);
                    }
                    if txs[ti].is_wildcard() {
                        last_wildcard = Some(tx_idx);
                    }
                    if pos > 0 {
                        let prev_idx = live_slice[pos - 1].1;
                        nonce_prev[ti] = Some(prev_idx);
                        nonce_next[prev_idx as usize] = Some(tx_idx);
                    }
                }
            }
        }

        // Collect `nonce_gaps` and `stale_nonces` in canonical `(sender, actual_nonce)` order.
        let mut nonce_gaps = Vec::new();
        let mut stale_nonces = Vec::new();
        for (&sender, chain) in &by_sender {
            for &(_, tx_idx) in chain {
                if let Some((expected_nonce, actual_nonce)) = gap_for_tx[tx_idx as usize] {
                    nonce_gaps.push(NonceGapTx {
                        tx_id: txs[tx_idx as usize].tx_id.clone(),
                        sender: sender.clone(),
                        expected_nonce,
                        actual_nonce,
                    });
                }
                if let Some((min_valid_nonce, actual_nonce)) = stale_for_tx[tx_idx as usize] {
                    stale_nonces.push(StaleNonceTx {
                        tx_id: txs[tx_idx as usize].tx_id.clone(),
                        sender: sender.clone(),
                        min_valid_nonce,
                        actual_nonce,
                    });
                }
            }
        }

        Ok(Self {
            sender_group,
            nonce_prev,
            nonce_next,
            is_wildcard_successor,
            wildcard_pred_tx,
            gap_for_tx,
            stale_for_tx,
            nonce_gaps,
            stale_nonces,
        })
    }

    /// Dense nonce-chain segment id (`None` if `tx.nonce.is_none()`; stale `< base_nonce`
    /// and live `>= base_nonce` segments of the same sender carry distinct group ids).
    #[inline]
    pub fn group_of(&self, tx_idx: usize) -> Option<u32> {
        let g = self.sender_group[tx_idx];
        (g != u32::MAX).then_some(g)
    }

    /// Returns true iff `cand_pred` and `tx` are both in the active batch, share a sender
    /// segment, and `cand_pred.nonce < tx.nonce` (MIP 605 §3.3.3).
    #[inline]
    pub fn is_nonce_pred(&self, cand_pred: u32, tx: u32, txs: &[SequencedTx]) -> bool {
        let g_pred = self.sender_group[cand_pred as usize];
        if g_pred == u32::MAX || g_pred != self.sender_group[tx as usize] {
            return false;
        }
        match (txs[cand_pred as usize].nonce, txs[tx as usize].nonce) {
            (Some(np), Some(nt)) => np < nt,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DefaultOrderReadyKey<'a> {
    is_wildcard: bool,
    tie: CanonicalTieBreakKey<'a>,
    tx_idx: u32,
}

impl Ord for DefaultOrderReadyKey<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.is_wildcard
            .cmp(&other.is_wildcard)
            .then_with(|| self.tie.cmp(&other.tie))
            .then_with(|| self.tx_idx.cmp(&other.tx_idx))
    }
}

impl PartialOrd for DefaultOrderReadyKey<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Computes MIP 605 §3.3.1 Default Order respecting present mandatory nonce predecessors.
pub fn compute_default_ranks(txs: &[SequencedTx], nonces: &NonceInfo) -> ApesResult<Vec<u32>> {
    let n = txs.len();
    let mut heap: BinaryHeap<Reverse<DefaultOrderReadyKey<'_>>> = BinaryHeap::with_capacity(n);
    for (i, tx) in txs.iter().enumerate() {
        if nonces.nonce_prev[i].is_none() {
            let idx = u32::try_from(i).map_err(|_| ApesError::BatchTooLarge { len: n })?;
            heap.push(Reverse(DefaultOrderReadyKey {
                is_wildcard: tx.is_wildcard(),
                tie: tx.tie_break_key(),
                tx_idx: idx,
            }));
        }
    }

    let mut default_rank = vec![0u32; n];
    let mut rank_counter: u32 = 0;
    while let Some(Reverse(item)) = heap.pop() {
        let u = item.tx_idx;
        default_rank[u as usize] = rank_counter;
        rank_counter += 1;
        if let Some(next) = nonces.nonce_next[u as usize] {
            let tx = &txs[next as usize];
            heap.push(Reverse(DefaultOrderReadyKey {
                is_wildcard: tx.is_wildcard(),
                tie: tx.tie_break_key(),
                tx_idx: next,
            }));
        }
    }
    Ok(default_rank)
}

/// Contiguous CSR storage for scored preference-matrix rows `M(t, *)`.
#[derive(Debug)]
pub struct RowArena {
    pub num_apps: usize,
    offsets: Vec<u32>,
    entries: Vec<(AppIdx, Score)>,
}

impl RowArena {
    pub fn build(
        registry: &PreferenceRegistry,
        txs: &[SequencedTx],
        nonces: &NonceInfo,
        strict_registry_check: bool,
        abort_on_nonce_gap: bool,
        multi_opinion_fee_floor: Option<MultiOpinionFeeFloor>,
    ) -> ApesResult<Self> {
        let n = txs.len();
        let mut app_to_dense: BTreeMap<&AppId, AppIdx> = BTreeMap::new();
        for (idx, prefs) in registry.iter().enumerate() {
            let dense = u32::try_from(idx).map_err(|_| ApesError::BatchTooLarge {
                len: registry.len(),
            })?;
            app_to_dense.insert(&prefs.app_id, dense);
        }
        let num_apps = app_to_dense.len();

        let mut offsets = Vec::with_capacity(n + 1);
        let mut entries: Vec<(AppIdx, Score)> = Vec::with_capacity(n * 2);
        offsets.push(0);

        for (i, tx) in txs.iter().enumerate() {
            if matches!(tx.interactions, InteractionDeclaration::Wildcard) {
                offsets.push(
                    u32::try_from(entries.len())
                        .map_err(|_| ApesError::BatchTooLarge { len: entries.len() })?,
                );
                continue;
            }

            let scope = tx.interactions.scope();
            let row_start = entries.len();
            for entry in tx.interactions.entries() {
                let Some(&app_idx) = app_to_dense.get(&entry.app_id) else {
                    if strict_registry_check {
                        return Err(ApesError::UnregisteredApp {
                            tx_id: tx.tx_id.clone(),
                            app_id: entry.app_id.clone(),
                        });
                    }
                    continue;
                };
                if let Some(prefs) = registry.get(&entry.app_id)
                    && let Some(score) = prefs.score_interaction_with_floor(
                        &tx.tx_id,
                        &tx.sender,
                        scope,
                        entry,
                        tx.priority_fee,
                        multi_opinion_fee_floor,
                    )?
                {
                    entries.push((app_idx, score));
                }
            }

            // MIP 605 §3.3.4 prunes unanimity links of wildcard nonce-successors.
            // Similarly, when `abort_on_nonce_gap` is enabled, unexecutable gap or stale
            // transactions have their unanimity links pruned so they cannot distort valid txs.
            if nonces.is_wildcard_successor[i]
                || (abort_on_nonce_gap
                    && (nonces.gap_for_tx[i].is_some() || nonces.stale_for_tx[i].is_some()))
            {
                entries.truncate(row_start);
            } else {
                entries[row_start..].sort_unstable_by_key(|&(app, _)| app);
            }

            let end = u32::try_from(entries.len())
                .map_err(|_| ApesError::BatchTooLarge { len: entries.len() })?;
            offsets.push(end);
        }

        Ok(Self {
            num_apps,
            offsets,
            entries,
        })
    }

    #[inline]
    pub fn row(&self, tx_idx: u32) -> &[(AppIdx, Score)] {
        let s = self.offsets[tx_idx as usize] as usize;
        let e = self.offsets[tx_idx as usize + 1] as usize;
        &self.entries[s..e]
    }
}

/// Twin bucket of equal-score, un-nonced, single-declared-app, acyclic transactions.
#[derive(Debug)]
pub struct SingleBucket {
    pub app: AppIdx,
    pub pos_in_app: u32,
    pub score: Score,
    /// Transaction indices (`0..n`) sorted by `default_rank` ascending.
    pub members: Vec<u32>,
}

/// Per-(explicit tx, app) pointers into that app's acyclic `SingleBucket` chain.
#[derive(Clone, Copy, Debug)]
struct AppBucketLink {
    app: AppIdx,
    /// Surviving `UnanimousPreference` incoming prefix `B_{app, p} -> m`.
    unanim_in: Option<u32>,
    /// Surviving `UnanimousPreference` outgoing suffix `m -> B_{app, q}`.
    unanim_out: Option<u32>,
}

/// Reusable scratch buffers filled by `CondensedGraph::apply_demotion`.
#[derive(Debug, Default)]
pub struct DemotionScratch {
    pub d_set: Vec<u32>,
    pub rest_set: Vec<u32>,
    pub blames: Vec<(u32, u32)>,
}

/// Compact strata barrier recording one MIP 605 §3.3.5 demotion `(Y \ D) -> D` over
/// explicit cnodes without allocating `|Y \ D| * |D|` quadratic edges during cycle breaking.
#[derive(Debug)]
struct DemotionRecord {
    rest_cnodes: Vec<u32>,
    d_cnodes: Vec<u32>,
}

/// Condensed preference + nonce graph.
///
/// Condensed node ID space (`0..num_cnodes`):
/// - `0..num_buckets`: `SingleBucket` supernodes (strictly un-nonced, single-app, and acyclic
///   once `shatter_cyclic_buckets` has run)
/// - `num_buckets..(num_buckets + num_explicit)`: 1-to-1 explicit `DenseTxIndex` nodes
#[derive(Debug)]
pub struct CondensedGraph {
    pub num_txs: usize,
    pub num_apps: usize,
    pub buckets: Vec<SingleBucket>,
    pub app_bucket_ranges: Vec<(u32, u32)>,
    pub explicit_txs: Vec<u32>,
    pub tx_to_cnode: Vec<u32>,

    bucket_unanim_out: Vec<Vec<(u32, bool)>>,

    explicit_nonce_out: Vec<Option<u32>>,
    explicit_nonce_in: Vec<Option<u32>>,

    /// Forward CSR of explicit -> explicit `UnanimousPreference` edges.
    unanim_offsets: Vec<u32>,
    unanim_targets: Vec<u32>,
    unanim_alive: Vec<bool>,

    /// Reverse CSR of explicit <- explicit `UnanimousPreference` edges: `(source_cnode, forward_csr_pos)`.
    unanim_in_offsets: Vec<u32>,
    unanim_in_entries: Vec<(u32, u32)>,

    explicit_bucket_links: Vec<Vec<AppBucketLink>>,
    demotion_records: Vec<DemotionRecord>,

    /// Reusable `O(1)` generation-stamped membership table for `apply_demotion`.
    cnode_stamp: Vec<u32>,
    cur_stamp: u32,
}

impl CondensedGraph {
    pub fn build(
        txs: &[SequencedTx],
        nonces: &NonceInfo,
        default_rank: &[u32],
        rows: &RowArena,
    ) -> ApesResult<Self> {
        let n = txs.len();
        let num_apps = rows.num_apps;

        // Audit Point #2: strictly gate twin buckets to un-nonced (`nonce.is_none()`),
        // single-declared-app, single-scored-app transactions.
        let mut per_app_singles: Vec<Vec<(Score, u32)>> = vec![Vec::new(); num_apps];
        let mut explicit_txs: Vec<u32> = Vec::new();
        for (i, tx) in txs.iter().enumerate() {
            let idx = u32::try_from(i).map_err(|_| ApesError::BatchTooLarge { len: n })?;
            let r = rows.row(idx);
            let eligible_for_bucket = tx.nonce.is_none()
                && !tx.is_wildcard()
                && tx.interactions.entries().len() == 1
                && r.len() == 1;
            if eligible_for_bucket {
                let (app, score) = r[0];
                per_app_singles[app as usize].push((score, idx));
            } else {
                explicit_txs.push(idx);
            }
        }

        // Build descending-score twin buckets per app.
        let mut buckets: Vec<SingleBucket> = Vec::new();
        let mut app_bucket_ranges = vec![(0u32, 0u32); num_apps];
        let mut tx_to_cnode = vec![u32::MAX; n];

        for (app_usize, singles) in per_app_singles.iter_mut().enumerate() {
            let start =
                u32::try_from(buckets.len()).map_err(|_| ApesError::BatchTooLarge { len: n })?;
            if singles.is_empty() {
                app_bucket_ranges[app_usize] = (start, start);
                continue;
            }
            singles.sort_unstable_by(|&(sa, ta), &(sb, tb)| {
                sb.cmp(&sa)
                    .then_with(|| default_rank[ta as usize].cmp(&default_rank[tb as usize]))
            });

            let app_id =
                u32::try_from(app_usize).map_err(|_| ApesError::BatchTooLarge { len: num_apps })?;
            let mut pos_in_app: u32 = 0;
            let mut cur_score = singles[0].0;
            let mut cur_members = Vec::new();
            for &(sc, tx_idx) in singles.iter() {
                if sc != cur_score {
                    let b_cnode = u32::try_from(buckets.len())
                        .map_err(|_| ApesError::BatchTooLarge { len: n })?;
                    for &m in &cur_members {
                        tx_to_cnode[m as usize] = b_cnode;
                    }
                    buckets.push(SingleBucket {
                        app: app_id,
                        pos_in_app,
                        score: cur_score,
                        members: cur_members,
                    });
                    pos_in_app += 1;
                    cur_score = sc;
                    cur_members = Vec::new();
                }
                cur_members.push(tx_idx);
            }
            let b_cnode =
                u32::try_from(buckets.len()).map_err(|_| ApesError::BatchTooLarge { len: n })?;
            for &m in &cur_members {
                tx_to_cnode[m as usize] = b_cnode;
            }
            buckets.push(SingleBucket {
                app: app_id,
                pos_in_app,
                score: cur_score,
                members: cur_members,
            });
            let end =
                u32::try_from(buckets.len()).map_err(|_| ApesError::BatchTooLarge { len: n })?;
            app_bucket_ranges[app_usize] = (start, end);
        }

        let num_buckets = buckets.len();
        let num_explicit = explicit_txs.len();
        let num_buckets_u32 =
            u32::try_from(num_buckets).map_err(|_| ApesError::BatchTooLarge { len: n })?;

        for (e_idx, &tx_idx) in explicit_txs.iter().enumerate() {
            let e_u32 =
                u32::try_from(e_idx).map_err(|_| ApesError::BatchTooLarge { len: num_explicit })?;
            tx_to_cnode[tx_idx as usize] = num_buckets_u32 + e_u32;
        }

        // Intra-batch mandatory nonce edges (only when both endpoints exist in `txs`).
        let mut explicit_nonce_out = vec![None; num_explicit];
        let mut explicit_nonce_in = vec![None; num_explicit];
        for (e_idx, &tx_idx) in explicit_txs.iter().enumerate() {
            if let Some(next_tx) = nonces.nonce_next[tx_idx as usize] {
                explicit_nonce_out[e_idx] = Some(tx_to_cnode[next_tx as usize]);
            }
            if let Some(prev_tx) = nonces.nonce_prev[tx_idx as usize] {
                explicit_nonce_in[e_idx] = Some(tx_to_cnode[prev_tx as usize]);
            }
        }

        // Connect explicit nodes to per-app bucket chains via binary search.
        let mut bucket_unanim_out: Vec<Vec<(u32, bool)>> = vec![Vec::new(); num_buckets];
        let mut explicit_bucket_links: Vec<Vec<AppBucketLink>> = Vec::with_capacity(num_explicit);
        let mut app_explicit: Vec<Vec<u32>> = vec![Vec::new(); num_apps];

        for (e_idx, &tx_idx) in explicit_txs.iter().enumerate() {
            let e_u32 =
                u32::try_from(e_idx).map_err(|_| ApesError::BatchTooLarge { len: num_explicit })?;
            let e_cnode = num_buckets_u32 + e_u32;
            let r = rows.row(tx_idx);
            let mut links = Vec::with_capacity(r.len());

            for &(app, score_m) in r {
                app_explicit[app as usize].push(e_u32);
                let (b_start, b_end) = app_bucket_ranges[app as usize];
                if b_start < b_end {
                    let app_slice = &buckets[b_start as usize..b_end as usize];
                    let first_le = app_slice.partition_point(|b| b.score > score_m);
                    let unanim_in = if first_le > 0 {
                        let p = u32::try_from(first_le - 1)
                            .map_err(|_| ApesError::BatchTooLarge { len: n })?;
                        bucket_unanim_out[(b_start + p) as usize].push((e_cnode, true));
                        Some(p)
                    } else {
                        None
                    };

                    let first_lt = app_slice.partition_point(|b| b.score >= score_m);
                    let unanim_out = if first_lt < app_slice.len() {
                        Some(
                            u32::try_from(first_lt)
                                .map_err(|_| ApesError::BatchTooLarge { len: n })?,
                        )
                    } else {
                        None
                    };

                    if unanim_in.is_some() || unanim_out.is_some() {
                        links.push(AppBucketLink {
                            app,
                            unanim_in,
                            unanim_out,
                        });
                    }
                }
            }
            explicit_bucket_links.push(links);
        }

        // Build exact pruned explicit <-> explicit unanimity links.
        let mut adj_lists: Vec<Vec<u32>> = vec![Vec::new(); num_explicit];
        for (app_usize, members) in app_explicit.iter().enumerate() {
            let Ok(cur_app) = u32::try_from(app_usize) else {
                continue;
            };
            for i in 0..members.len() {
                let eu = members[i];
                let tu = explicit_txs[eu as usize];
                let ru = rows.row(tu);
                for &ev in &members[i + 1..] {
                    let tv = explicit_txs[ev as usize];
                    let rv = rows.row(tv);
                    match compare_rows_at_first_shared_app(ru, rv, cur_app) {
                        Some(std::cmp::Ordering::Greater) => {
                            if !nonces.is_nonce_pred(tv, tu, txs) {
                                adj_lists[eu as usize].push(num_buckets_u32 + ev);
                            }
                        }
                        Some(std::cmp::Ordering::Less) => {
                            if !nonces.is_nonce_pred(tu, tv, txs) {
                                adj_lists[ev as usize].push(num_buckets_u32 + eu);
                            }
                        }
                        Some(std::cmp::Ordering::Equal) | None => {}
                    }
                }
            }
        }

        let total_unanim: usize = adj_lists.iter().map(Vec::len).sum();
        let mut unanim_offsets = Vec::with_capacity(num_explicit + 1);
        let mut unanim_targets = Vec::with_capacity(total_unanim);
        let mut in_counts = vec![0u32; num_explicit];
        unanim_offsets.push(0);
        for mut list in adj_lists {
            list.sort_unstable();
            for &target_cnode in &list {
                in_counts[(target_cnode - num_buckets_u32) as usize] += 1;
            }
            unanim_targets.extend_from_slice(&list);
            let end =
                u32::try_from(unanim_targets.len()).map_err(|_| ApesError::BatchTooLarge {
                    len: unanim_targets.len(),
                })?;
            unanim_offsets.push(end);
        }
        let unanim_alive = vec![true; unanim_targets.len()];

        // Build reverse incoming CSR (`unanim_in_offsets` + `unanim_in_entries`) for O(in_deg)
        // incoming edge deletion during demotion.
        let mut unanim_in_offsets = Vec::with_capacity(num_explicit + 1);
        unanim_in_offsets.push(0);
        let mut acc: u32 = 0;
        for &cnt in &in_counts {
            acc += cnt;
            unanim_in_offsets.push(acc);
        }
        let mut write_cursor = unanim_in_offsets[..num_explicit].to_vec();
        let mut unanim_in_entries = vec![(0u32, 0u32); unanim_targets.len()];
        for eu in 0..num_explicit {
            let Ok(eu_u32) = u32::try_from(eu) else {
                break;
            };
            let src_cnode = num_buckets_u32 + eu_u32;
            let start = unanim_offsets[eu] as usize;
            let end = unanim_offsets[eu + 1] as usize;
            for (pos, &target_cnode) in unanim_targets[start..end].iter().enumerate() {
                let Ok(edge_pos) = u32::try_from(start + pos) else {
                    break;
                };
                let target_ei = (target_cnode - num_buckets_u32) as usize;
                let slot = write_cursor[target_ei] as usize;
                unanim_in_entries[slot] = (src_cnode, edge_pos);
                write_cursor[target_ei] += 1;
            }
        }

        let num_cnodes = num_buckets + num_explicit;
        Ok(Self {
            num_txs: n,
            num_apps,
            buckets,
            app_bucket_ranges,
            explicit_txs,
            tx_to_cnode,
            bucket_unanim_out,
            explicit_nonce_out,
            explicit_nonce_in,
            unanim_offsets,
            unanim_targets,
            unanim_alive,
            unanim_in_offsets,
            unanim_in_entries,
            explicit_bucket_links,
            demotion_records: Vec::new(),
            cnode_stamp: vec![0; num_cnodes],
            cur_stamp: 0,
        })
    }

    #[inline]
    pub fn num_buckets(&self) -> usize {
        self.buckets.len()
    }

    #[inline]
    pub fn num_cnodes(&self) -> usize {
        self.buckets.len() + self.explicit_txs.len()
    }

    #[inline]
    pub fn is_bucket(&self, cnode: u32) -> bool {
        (cnode as usize) < self.buckets.len()
    }

    #[inline]
    pub fn explicit_idx(&self, cnode: u32) -> usize {
        (cnode as usize) - self.buckets.len()
    }

    #[inline]
    pub fn explicit_nonce_pred_cnode(&self, cnode: u32) -> Option<u32> {
        if self.is_bucket(cnode) {
            None
        } else {
            self.explicit_nonce_in[self.explicit_idx(cnode)]
        }
    }

    /// Returns true iff `target` is `root` or a downstream nonce successor of `root`.
    fn is_same_live_nonce_chain(&self, root: u32, target: u32) -> bool {
        let mut cur = root;
        while !self.is_bucket(cur) {
            if cur == target {
                return true;
            }
            let Some(nx) = self.explicit_nonce_out[self.explicit_idx(cur)] else {
                break;
            };
            cur = nx;
        }
        false
    }

    fn alloc_stamp_pair(&mut self) -> (u32, u32) {
        if self.cur_stamp >= u32::MAX - 2 {
            self.cnode_stamp.fill(0);
            self.cur_stamp = 0;
        }
        let s1 = self.cur_stamp + 1;
        let s2 = self.cur_stamp + 2;
        self.cur_stamp = s2;
        (s1, s2)
    }

    /// Appends live outgoing neighbors capable of participating in an SCC (omits
    /// `DemotionRecord` fallback strata, which never lie on a cycle).
    pub fn push_scc_neighbors(&self, cnode: u32, out: &mut Vec<u32>) {
        let ci = cnode as usize;
        let nb = self.buckets.len();
        if ci < nb {
            let b = &self.buckets[ci];
            let (_, app_end) = self.app_bucket_ranges[b.app as usize];
            if cnode + 1 < app_end {
                out.push(cnode + 1);
            }
            for &(target, alive) in &self.bucket_unanim_out[ci] {
                if alive {
                    out.push(target);
                }
            }
        } else {
            let ei = ci - nb;
            if let Some(nx) = self.explicit_nonce_out[ei] {
                out.push(nx);
            }
            let start = self.unanim_offsets[ei] as usize;
            let end = self.unanim_offsets[ei + 1] as usize;
            for pos in start..end {
                if self.unanim_alive[pos] {
                    out.push(self.unanim_targets[pos]);
                }
            }
            for link in &self.explicit_bucket_links[ei] {
                if let Some(q) = link.unanim_out {
                    let (b_start, _) = self.app_bucket_ranges[link.app as usize];
                    out.push(b_start + q);
                }
            }
        }
    }

    /// Executes one MIP 605 §3.3.5 demotion step for one or more root victims `d_roots`
    /// inside cyclic component `comp` (sorted ascending by cnode id), writing `D`, `Y \ D`,
    /// and `(d_tx_idx, blame_tx_idx)` pairs into `scratch`.
    pub fn apply_demotion(
        &mut self,
        comp: &[u32],
        d_roots: &[u32],
        policy: CycleResolutionPolicy,
        demotion_count: &mut [u32],
        scratch: &mut DemotionScratch,
    ) -> ApesResult<()> {
        let out_d_set = &mut scratch.d_set;
        let out_rest_set = &mut scratch.rest_set;
        let out_blames = &mut scratch.blames;
        out_d_set.clear();
        out_rest_set.clear();
        out_blames.clear();

        if d_roots.is_empty() {
            return Err(ApesError::DagInvariant(
                "demotion step requires at least one victim cnode".to_owned(),
            ));
        }

        let (d_tag, rest_tag) = self.alloc_stamp_pair();
        let mut accepted_roots: Vec<u32> = Vec::with_capacity(d_roots.len());
        let mut chain_buf: Vec<u32> = Vec::new();

        // Build D = U_r ({d_r} U (nonce_successors(d_r) ∩ Y)), ensuring `|D| < |comp|` so
        // `Y \ D` is always non-empty.
        for (r_idx, &d_cnode) in d_roots.iter().enumerate() {
            if self.is_bucket(d_cnode) {
                return Err(ApesError::DagInvariant(
                    "demotion victim cannot be an un-nonced single-opinion bucket".to_owned(),
                ));
            }
            if self.cnode_stamp[d_cnode as usize] == d_tag {
                continue;
            }
            chain_buf.clear();
            chain_buf.push(d_cnode);
            let mut cur = d_cnode;
            while !self.is_bucket(cur) {
                let Some(nx) = self.explicit_nonce_out[self.explicit_idx(cur)] else {
                    break;
                };
                if comp.binary_search(&nx).is_ok() && self.cnode_stamp[nx as usize] != d_tag {
                    chain_buf.push(nx);
                }
                cur = nx;
            }
            if r_idx > 0 && out_d_set.len() + chain_buf.len() >= comp.len() {
                break;
            }
            let blame_tx_idx = self.explicit_txs[self.explicit_idx(d_cnode)];
            accepted_roots.push(d_cnode);
            for &v in &chain_buf {
                self.cnode_stamp[v as usize] = d_tag;
                out_d_set.push(v);
                let d_tx_idx = self.explicit_txs[self.explicit_idx(v)];
                out_blames.push((d_tx_idx, blame_tx_idx));
            }
        }
        out_d_set.sort_unstable();

        // Partition `comp` into `D` and `Y \ D`, recording contiguous bucket intervals
        // `[L_a, R_a]` per app and keeping only explicit nodes + `B_{a, R_a}` in the
        // compact barrier predecessor list (when `comp` is large).
        let mut app_intervals: Vec<(AppIdx, u32, u32)> = Vec::new();
        let mut barrier_rest_cnodes: Vec<u32> = Vec::with_capacity(comp.len());
        let keep_all_buckets_in_record = comp.len() <= 64;

        for &v in comp {
            if self.cnode_stamp[v as usize] == d_tag {
                let tx_idx = self.explicit_txs[self.explicit_idx(v)];
                demotion_count[tx_idx as usize] += 1;
            } else {
                self.cnode_stamp[v as usize] = rest_tag;
                out_rest_set.push(v);
                if self.is_bucket(v) {
                    let b = &self.buckets[v as usize];
                    if let Some(last) = app_intervals.last_mut()
                        && last.0 == b.app
                    {
                        last.2 = b.pos_in_app;
                    } else {
                        app_intervals.push((b.app, b.pos_in_app, b.pos_in_app));
                    }
                    if keep_all_buckets_in_record {
                        barrier_rest_cnodes.push(v);
                    }
                } else {
                    barrier_rest_cnodes.push(v);
                }
            }
        }
        if !keep_all_buckets_in_record {
            for &(app, _, r_pos) in &app_intervals {
                let (b_start, _) = self.app_bucket_ranges[app as usize];
                barrier_rest_cnodes.push(b_start + r_pos);
            }
        }

        let strip_all_outgoing_from_d =
            matches!(policy, CycleResolutionPolicy::AsymmetricCycleBlame);

        // 1. Remove outgoing unanimity links from `D` in `O(out_deg(D))`.
        //    Under `AsymmetricCycleBlame`, also strip outgoing unanimity links from any
        //    downstream intra-batch nonce successors of each accepted root outside `Y`, closing
        //    the 2-nonce + disagreement trampoline `y -> c_1 -(nonce)-> c_2 -> x`.
        if strip_all_outgoing_from_d {
            for &d_root in &accepted_roots {
                let mut cur_succ = d_root;
                loop {
                    let ui = self.explicit_idx(cur_succ);
                    let start = self.unanim_offsets[ui] as usize;
                    let end = self.unanim_offsets[ui + 1] as usize;
                    for pos in start..end {
                        if !self.unanim_alive[pos] {
                            continue;
                        }
                        let w = self.unanim_targets[pos];
                        // Preserve intra-chain forward links among `d_root` and its own nonce successors.
                        if !self.is_same_live_nonce_chain(d_root, w) {
                            self.unanim_alive[pos] = false;
                        }
                    }
                    for link in &mut self.explicit_bucket_links[ui] {
                        link.unanim_out = None;
                    }
                    let Some(nx) = self.explicit_nonce_out[ui] else {
                        break;
                    };
                    cur_succ = nx;
                }
            }
        } else {
            for &u in out_d_set.iter() {
                let ui = self.explicit_idx(u);
                let start = self.unanim_offsets[ui] as usize;
                let end = self.unanim_offsets[ui + 1] as usize;
                for pos in start..end {
                    if self.unanim_alive[pos]
                        && self.cnode_stamp[self.unanim_targets[pos] as usize] == rest_tag
                    {
                        self.unanim_alive[pos] = false;
                    }
                }
            }
        }

        // 2. Remove incoming explicit -> explicit unanimity links from `Y \ D` into `D`
        //    via reverse CSR in `O(in_deg(D))`, and update bucket <-> `D` interval pointers.
        for &d in out_d_set.iter() {
            let di = self.explicit_idx(d);
            let in_start = self.unanim_in_offsets[di] as usize;
            let in_end = self.unanim_in_offsets[di + 1] as usize;
            for &(src_cnode, fwd_pos) in &self.unanim_in_entries[in_start..in_end] {
                if self.cnode_stamp[src_cnode as usize] == rest_tag {
                    self.unanim_alive[fwd_pos as usize] = false;
                }
            }

            for &(app, l_pos, r_pos) in &app_intervals {
                let (b_start, b_end) = self.app_bucket_ranges[app as usize];
                let g_a = b_end - b_start;
                if let Some(link) = self.explicit_bucket_links[di]
                    .iter_mut()
                    .find(|lk| lk.app == app)
                {
                    if let Some(q) = link.unanim_out {
                        let next_q = q.max(r_pos + 1);
                        link.unanim_out = (next_q < g_a).then_some(next_q);
                    }
                    if let Some(p) = link.unanim_in
                        && p >= l_pos
                    {
                        for entry in &mut self.bucket_unanim_out[(b_start + p) as usize] {
                            if entry.0 == d {
                                entry.1 = false;
                            }
                        }
                        if l_pos > 0 {
                            let new_p = l_pos - 1;
                            link.unanim_in = Some(new_p);
                            self.bucket_unanim_out[(b_start + new_p) as usize].push((d, true));
                        } else {
                            link.unanim_in = None;
                        }
                    }
                }
            }
        }

        // 3. Record imposed `(Y \ D) -> D` comparison barrier in `O(|Y|)`.
        if !barrier_rest_cnodes.is_empty() && !out_d_set.is_empty() {
            self.demotion_records.push(DemotionRecord {
                rest_cnodes: barrier_rest_cnodes,
                d_cnodes: out_d_set.clone(),
            });
        }

        Ok(())
    }

    /// Emergency consensus DoS fallback (`EngineConfig::max_demotions_per_block`): strips
    /// remaining intra-component `UnanimousPreference` edges incident to explicit nodes in
    /// `comp` in `O(|comp| + deg(comp))` so `comp` becomes 100% acyclic and falls back to
    /// MIP 605 §3.3.1 Default Order in Kahn completion while preserving every mandatory
    /// `Nonce` edge and every intra-app `SingleBucket` chain.
    pub fn collapse_scc_to_default_order(
        &mut self,
        comp: &[u32],
        blame_cnode: u32,
        policy: CycleResolutionPolicy,
        demotion_count: &mut [u32],
        out_blames: &mut Vec<(u32, u32)>,
    ) {
        out_blames.clear();
        let (comp_tag, _) = self.alloc_stamp_pair();
        let mut app_intervals: Vec<(AppIdx, u32, u32)> = Vec::new();
        for &v in comp {
            self.cnode_stamp[v as usize] = comp_tag;
            if self.is_bucket(v) {
                let b = &self.buckets[v as usize];
                if let Some(last) = app_intervals.last_mut()
                    && last.0 == b.app
                {
                    last.2 = b.pos_in_app;
                } else {
                    app_intervals.push((b.app, b.pos_in_app, b.pos_in_app));
                }
            }
        }

        let blame_tx_idx = self.explicit_txs[self.explicit_idx(blame_cnode)];
        let strip_all_outgoing = matches!(policy, CycleResolutionPolicy::AsymmetricCycleBlame);

        for &v in comp {
            if self.is_bucket(v) {
                continue;
            }
            let ui = self.explicit_idx(v);
            let tx_idx = self.explicit_txs[ui];
            demotion_count[tx_idx as usize] += 1;
            out_blames.push((tx_idx, blame_tx_idx));

            let start = self.unanim_offsets[ui] as usize;
            let end = self.unanim_offsets[ui + 1] as usize;
            for pos in start..end {
                if self.unanim_alive[pos]
                    && (strip_all_outgoing
                        || self.cnode_stamp[self.unanim_targets[pos] as usize] == comp_tag)
                {
                    self.unanim_alive[pos] = false;
                }
            }

            if strip_all_outgoing {
                for link in &mut self.explicit_bucket_links[ui] {
                    link.unanim_out = None;
                }
            }

            for &(app, l_pos, r_pos) in &app_intervals {
                let (b_start, b_end) = self.app_bucket_ranges[app as usize];
                let g_a = b_end - b_start;
                if let Some(link) = self.explicit_bucket_links[ui]
                    .iter_mut()
                    .find(|lk| lk.app == app)
                {
                    if let Some(q) = link.unanim_out {
                        let next_q = q.max(r_pos + 1);
                        link.unanim_out = (next_q < g_a).then_some(next_q);
                    }
                    if let Some(p) = link.unanim_in
                        && p >= l_pos
                    {
                        for entry in &mut self.bucket_unanim_out[(b_start + p) as usize] {
                            if entry.0 == v {
                                entry.1 = false;
                            }
                        }
                        if l_pos > 0 {
                            let new_p = l_pos - 1;
                            link.unanim_in = Some(new_p);
                            self.bucket_unanim_out[(b_start + new_p) as usize].push((v, true));
                        } else {
                            link.unanim_in = None;
                        }
                    }
                }
            }
        }
    }

    /// Runs MIP 605 §3.3.6 Kahn topological completion over surviving unanimity links,
    /// mandatory nonce edges, and `DemotionRecord` strata barriers, breaking open choices
    /// by `default_rank` ascending (highest in §3.3.1 Default Order).
    pub fn kahn_complete(&self, default_rank: &[u32]) -> ApesResult<Vec<u32>> {
        let nc = self.num_cnodes();
        let nb = self.buckets.len();
        let mut indeg = vec![0u32; nc];
        let mut neigh_buf = Vec::new();

        for c in 0..nc {
            let Ok(cu) = u32::try_from(c) else {
                break;
            };
            neigh_buf.clear();
            self.push_scc_neighbors(cu, &mut neigh_buf);
            neigh_buf.sort_unstable();
            neigh_buf.dedup();
            for &w in &neigh_buf {
                indeg[w as usize] += 1;
            }
        }

        // Wire `DemotionRecord` barriers: each record `r_idx` holds one incoming count on
        // each `d in rec.d_cnodes` until all `rec.rest_cnodes.len()` predecessors complete.
        let mut record_remaining: Vec<usize> = Vec::with_capacity(self.demotion_records.len());
        let mut cnode_to_records: Vec<Vec<u32>> = vec![Vec::new(); nc];
        for (r_idx, rec) in self.demotion_records.iter().enumerate() {
            let r_u32 = u32::try_from(r_idx).map_err(|_| ApesError::BatchTooLarge {
                len: self.demotion_records.len(),
            })?;
            record_remaining.push(rec.rest_cnodes.len());
            for &y in &rec.rest_cnodes {
                cnode_to_records[y as usize].push(r_u32);
            }
            for &d in &rec.d_cnodes {
                indeg[d as usize] += 1;
            }
        }

        let mut bucket_remaining: Vec<usize> =
            self.buckets.iter().map(|b| b.members.len()).collect();

        let mut ready: BinaryHeap<Reverse<(u32, u32)>> = BinaryHeap::with_capacity(self.num_txs);
        for (c, &d) in indeg.iter().enumerate() {
            if d == 0 {
                if c < nb {
                    for &tx_idx in &self.buckets[c].members {
                        ready.push(Reverse((default_rank[tx_idx as usize], tx_idx)));
                    }
                } else {
                    let tx_idx = self.explicit_txs[c - nb];
                    ready.push(Reverse((default_rank[tx_idx as usize], tx_idx)));
                }
            }
        }

        let mut order = Vec::with_capacity(self.num_txs);
        while let Some(Reverse((_, tx_idx))) = ready.pop() {
            order.push(tx_idx);
            let cnode = self.tx_to_cnode[tx_idx as usize];
            let ci = cnode as usize;
            let unlock = if ci < nb {
                bucket_remaining[ci] -= 1;
                bucket_remaining[ci] == 0
            } else {
                true
            };

            if unlock {
                neigh_buf.clear();
                self.push_scc_neighbors(cnode, &mut neigh_buf);
                neigh_buf.sort_unstable();
                neigh_buf.dedup();
                for &w in &neigh_buf {
                    let wi = w as usize;
                    indeg[wi] -= 1;
                    if indeg[wi] == 0 {
                        if wi < nb {
                            for &m_tx in &self.buckets[wi].members {
                                ready.push(Reverse((default_rank[m_tx as usize], m_tx)));
                            }
                        } else {
                            let m_tx = self.explicit_txs[wi - nb];
                            ready.push(Reverse((default_rank[m_tx as usize], m_tx)));
                        }
                    }
                }

                for &r_u32 in &cnode_to_records[ci] {
                    let ri = r_u32 as usize;
                    record_remaining[ri] -= 1;
                    if record_remaining[ri] == 0 {
                        for &d in &self.demotion_records[ri].d_cnodes {
                            let di = d as usize;
                            indeg[di] -= 1;
                            if indeg[di] == 0 {
                                let m_tx = self.explicit_txs[di - nb];
                                ready.push(Reverse((default_rank[m_tx as usize], m_tx)));
                            }
                        }
                    }
                }
            }
        }

        if order.len() != self.num_txs {
            return Err(ApesError::DagInvariant(format!(
                "residual cycle in Kahn completion: placed {} of {} transactions",
                order.len(),
                self.num_txs
            )));
        }
        Ok(order)
    }

    /// Computes for each transaction `0..num_txs` whether it participates in at least one
    /// surviving `UnanimousPreference` link in the resolved DAG.
    pub fn surviving_unanimity_flags(&self) -> Vec<bool> {
        let nb = self.buckets.len();
        let mut cnode_has = vec![false; self.num_cnodes()];

        for (bi, b) in self.buckets.iter().enumerate() {
            let (b_start, b_end) = self.app_bucket_ranges[b.app as usize];
            if b_end - b_start >= 2 {
                cnode_has[bi] = true;
            }
            for &(target, alive) in &self.bucket_unanim_out[bi] {
                if alive {
                    cnode_has[bi] = true;
                    cnode_has[target as usize] = true;
                }
            }
        }

        for ei in 0..self.explicit_txs.len() {
            let u_cnode = nb + ei;
            let start = self.unanim_offsets[ei] as usize;
            let end = self.unanim_offsets[ei + 1] as usize;
            for pos in start..end {
                if self.unanim_alive[pos] {
                    cnode_has[u_cnode] = true;
                    cnode_has[self.unanim_targets[pos] as usize] = true;
                }
            }
            for link in &self.explicit_bucket_links[ei] {
                let (b_start, _) = self.app_bucket_ranges[link.app as usize];
                if let Some(q) = link.unanim_out {
                    cnode_has[u_cnode] = true;
                    cnode_has[(b_start + q) as usize] = true;
                }
                if let Some(p) = link.unanim_in {
                    cnode_has[u_cnode] = true;
                    cnode_has[(b_start + p) as usize] = true;
                }
            }
        }

        let mut tx_flags = vec![false; self.num_txs];
        for (tx_idx, flag) in tx_flags.iter_mut().enumerate() {
            *flag = cnode_has[self.tx_to_cnode[tx_idx] as usize];
        }
        tx_flags
    }

    /// Exports linear-sized canonical `DagEdge`s over `DenseTxIndex(0..num_txs)`.
    ///
    /// Every emitted edge strictly increases topological position `raw_pos` (`raw_pos[from] < raw_pos[to]`),
    /// and star-bridge hubs prefer surviving `executed_mask` transactions so executed endpoints
    /// never dead-end into an aborted hub during wave propagation.
    pub fn export_dag_edges(&self, raw_pos: &[u32], executed_mask: &[bool]) -> Vec<DagEdge> {
        let nb = self.buckets.len();
        let mut edges = Vec::new();
        let mut single_u = [0u32; 1];
        let mut single_v = [0u32; 1];

        let emit_pair = |from_members: &[u32],
                         to_members: &[u32],
                         kind: DagEdgeKind,
                         out: &mut Vec<DagEdge>| {
            if from_members.is_empty() || to_members.is_empty() {
                return;
            }
            if from_members.len() == 1 && to_members.len() == 1 {
                out.push(DagEdge {
                    from: DenseTxIndex(from_members[0]),
                    to: DenseTxIndex(to_members[0]),
                    kind,
                });
                return;
            }
            // Prefer the latest topological EXECUTED member of `from_members` (`hub_u`) and
            // earliest topological EXECUTED member of `to_members` (`hub_v`), falling back to
            // overall `raw_pos` extremes only when an entire side aborted. Because every `u` in
            // `from_members` precedes every `v` in `to_members` in Kahn completion,
            // `raw_pos[u] < raw_pos[v]` holds unconditionally for all cross-stratum pairs.
            let mut hub_u: Option<u32> = None;
            let mut fallback_u = from_members[0];
            for &u in from_members {
                if raw_pos[u as usize] > raw_pos[fallback_u as usize] {
                    fallback_u = u;
                }
                if executed_mask[u as usize]
                    && hub_u.is_none_or(|hu| raw_pos[u as usize] > raw_pos[hu as usize])
                {
                    hub_u = Some(u);
                }
            }
            let hub_u = hub_u.unwrap_or(fallback_u);

            let mut hub_v: Option<u32> = None;
            let mut fallback_v = to_members[0];
            for &v in to_members {
                if raw_pos[v as usize] < raw_pos[fallback_v as usize] {
                    fallback_v = v;
                }
                if executed_mask[v as usize]
                    && hub_v.is_none_or(|hv| raw_pos[v as usize] < raw_pos[hv as usize])
                {
                    hub_v = Some(v);
                }
            }
            let hub_v = hub_v.unwrap_or(fallback_v);

            for &u in from_members {
                out.push(DagEdge {
                    from: DenseTxIndex(u),
                    to: DenseTxIndex(hub_v),
                    kind,
                });
            }
            for &v in to_members {
                if v != hub_v {
                    out.push(DagEdge {
                        from: DenseTxIndex(hub_u),
                        to: DenseTxIndex(v),
                        kind,
                    });
                }
            }
        };

        // 1. Bucket outgoing edges (chain + unanimity).
        for (bi, b) in self.buckets.iter().enumerate() {
            let (_, app_end) = self.app_bucket_ranges[b.app as usize];
            if let Ok(bi_u32) = u32::try_from(bi)
                && bi_u32 + 1 < app_end
            {
                emit_pair(
                    &b.members,
                    &self.buckets[bi + 1].members,
                    DagEdgeKind::UnanimousPreference,
                    &mut edges,
                );
            }
            for &(target_cnode, alive) in &self.bucket_unanim_out[bi] {
                if alive {
                    single_v[0] = self.explicit_txs[self.explicit_idx(target_cnode)];
                    emit_pair(
                        &b.members,
                        &single_v,
                        DagEdgeKind::UnanimousPreference,
                        &mut edges,
                    );
                }
            }
        }

        // 2. Explicit outgoing edges (nonce + unanimity + bucket-unanimity).
        for ei in 0..self.explicit_txs.len() {
            single_u[0] = self.explicit_txs[ei];
            if let Some(nx_cnode) = self.explicit_nonce_out[ei] {
                single_v[0] = self.explicit_txs[nx_cnode as usize - nb];
                edges.push(DagEdge {
                    from: DenseTxIndex(single_u[0]),
                    to: DenseTxIndex(single_v[0]),
                    kind: DagEdgeKind::Nonce,
                });
            }
            let start = self.unanim_offsets[ei] as usize;
            let end = self.unanim_offsets[ei + 1] as usize;
            for pos in start..end {
                if self.unanim_alive[pos] {
                    let target = self.unanim_targets[pos];
                    single_v[0] = self.explicit_txs[target as usize - nb];
                    edges.push(DagEdge {
                        from: DenseTxIndex(single_u[0]),
                        to: DenseTxIndex(single_v[0]),
                        kind: DagEdgeKind::UnanimousPreference,
                    });
                }
            }
            for link in &self.explicit_bucket_links[ei] {
                if let Some(q) = link.unanim_out {
                    let (b_start, _) = self.app_bucket_ranges[link.app as usize];
                    let b = &self.buckets[(b_start + q) as usize];
                    emit_pair(
                        &single_u,
                        &b.members,
                        DagEdgeKind::UnanimousPreference,
                        &mut edges,
                    );
                }
            }
        }

        // 3. Imposed `CycleResolvedFallback` comparisons from `DemotionRecord`s.
        let mut rest_txs = Vec::new();
        let mut d_txs = Vec::new();
        for rec in &self.demotion_records {
            rest_txs.clear();
            for &c in &rec.rest_cnodes {
                if (c as usize) < nb {
                    rest_txs.extend_from_slice(&self.buckets[c as usize].members);
                } else {
                    rest_txs.push(self.explicit_txs[c as usize - nb]);
                }
            }
            d_txs.clear();
            for &c in &rec.d_cnodes {
                d_txs.push(self.explicit_txs[c as usize - nb]);
            }
            if rest_txs.len().saturating_mul(d_txs.len()) <= 64 {
                for &y_tx in &rest_txs {
                    for &d_tx in &d_txs {
                        edges.push(DagEdge {
                            from: DenseTxIndex(y_tx),
                            to: DenseTxIndex(d_tx),
                            kind: DagEdgeKind::CycleResolvedFallback,
                        });
                    }
                }
            } else {
                emit_pair(
                    &rest_txs,
                    &d_txs,
                    DagEdgeKind::CycleResolvedFallback,
                    &mut edges,
                );
            }
        }

        edges.sort_unstable();
        edges.dedup();
        edges
    }
}

#[inline]
fn compare_rows_at_first_shared_app(
    ru: &[(AppIdx, Score)],
    rv: &[(AppIdx, Score)],
    expected_first_app: AppIdx,
) -> Option<std::cmp::Ordering> {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut seen_shared = false;
    let mut u_strict = false;
    let mut v_strict = false;

    while i < ru.len() && j < rv.len() {
        let (au, su) = ru[i];
        let (av, sv) = rv[j];
        if au < av {
            i += 1;
        } else if av < au {
            j += 1;
        } else {
            if !seen_shared {
                if au != expected_first_app {
                    return None;
                }
                seen_shared = true;
            }
            if su > sv {
                u_strict = true;
                if v_strict {
                    return Some(std::cmp::Ordering::Equal);
                }
            } else if sv > su {
                v_strict = true;
                if u_strict {
                    return Some(std::cmp::Ordering::Equal);
                }
            }
            i += 1;
            j += 1;
        }
    }

    match (u_strict, v_strict) {
        (true, false) => Some(std::cmp::Ordering::Greater),
        (false, true) => Some(std::cmp::Ordering::Less),
        _ => Some(std::cmp::Ordering::Equal),
    }
}
