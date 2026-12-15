//! Top-level APES sequencing solver implementing MIP 605 (§3.3.1–§3.3.6),
//! Cadence multi-proposer nonce-gap tracking, cyclic bucket shattering,
//! fair `AsymmetricCycleBlame` trampoline stripping, demotion guardrails,
//! and conflict-aware parallel wave/lane partitioning.

use std::collections::BTreeMap;

use crate::config::EngineConfig;
use crate::dag::{
    AbortedTx, DagEdge, DecodedReceiptStatusByte, ResolvedDag, SequencingProvenance,
    TxSequencingReceipt,
};
use crate::error::{ApesError, ApesResult};
use crate::graph::{CondensedGraph, DemotionScratch, NonceInfo, RowArena, compute_default_ranks};
use crate::primitives::{AppId, SenderId, TxId};
use crate::reason::{AbortReason, OrderingReason};
use crate::scc::TarjanWorkspace;
use crate::scoring::PreferenceRegistry;
use crate::tx::{SequencedTx, validate_batch};

/// Resolves a batch of transactions against `registry` into a deterministic `ResolvedDag`.
pub fn resolve(
    registry: &PreferenceRegistry,
    txs: &[SequencedTx],
    config: &EngineConfig,
) -> ApesResult<ResolvedDag> {
    let empty_base_nonces = BTreeMap::new();
    resolve_with_base_nonces(registry, txs, config, &empty_base_nonces)
}

/// Resolves a batch of transactions against `registry` with optional known on-chain
/// starting account nonces (`base_nonces`) to detect missing cross-slot predecessors
/// across Cadence concurrent proposers in addition to intra-batch nonce jumps.
pub fn resolve_with_base_nonces(
    registry: &PreferenceRegistry,
    txs: &[SequencedTx],
    config: &EngineConfig,
    base_nonces: &BTreeMap<SenderId, u64>,
) -> ApesResult<ResolvedDag> {
    validate_batch(txs)?;
    let n = txs.len();
    if n == 0 {
        return Ok(ResolvedDag::default());
    }

    // 1. Intra-batch mandatory nonce chains (MIP 605 §3.3.3), Cadence nonce-gap detection,
    //    and Default Order ranks (§3.3.1).
    let nonces = NonceInfo::build(txs, base_nonces)?;
    let default_rank = compute_default_ranks(txs, &nonces)?;

    // 2. Preference-matrix scoring & wildcard-successor / gap-abort pruning (§3.3.2, §3.3.4).
    let rows = RowArena::build(
        registry,
        txs,
        &nonces,
        config.strict_registry_check,
        config.abort_on_nonce_gap,
        config.multi_opinion_fee_floor,
    )?;

    // 3. Build condensed preference + nonce graph (strictly gating buckets to un-nonced,
    //    single-declared-app, single-scored-app transactions).
    let mut graph = CondensedGraph::build(txs, &nonces, &default_rank, &rows)?;

    let mut tarjan = TarjanWorkspace::with_capacity(graph.num_cnodes());
    let mut initial_sccs: Vec<Vec<u32>> = Vec::new();
    tarjan.find_cyclic_all(
        graph.num_cnodes(),
        |v, out| graph.push_scc_neighbors(v, out),
        &mut initial_sccs,
    );

    let sccs_detected = initial_sccs.len();
    // Canonicalize initial `scc_id` (`0..sccs_detected`) by each component's unique minimum
    // `default_rank` so receipts are 100% invariant to input slice permutation.
    initial_sccs.sort_unstable_by_key(|comp| comp_min_default_rank(comp, &graph, &default_rank));
    let mut active_sccs: Vec<(u32, Vec<u32>)> = Vec::with_capacity(sccs_detected);
    for (idx, comp) in initial_sccs.into_iter().enumerate() {
        let scc_id =
            u32::try_from(idx).map_err(|_| ApesError::BatchTooLarge { len: sccs_detected })?;
        active_sccs.push((scc_id, comp));
    }

    // 4. Iterative MIP 605 §3.3.5 cycle breaking via demotion (with optional mega-SCC batching
    //    `config.demotion_batch_size` and hard DoS budget `config.max_demotions_per_block`).
    let mut demotion_count = vec![0u32; n];
    let mut last_demotion_info: Vec<Option<(u32, u32)>> = vec![None; n];
    let mut demotions_applied: usize = 0;
    let mut sccs_fallback_collapsed: usize = 0;
    let mut scratch = DemotionScratch::default();
    let mut sub_sccs: Vec<Vec<u32>> = Vec::new();
    let mut victim_roots: Vec<u32> = Vec::new();
    let batch_size = (config.demotion_batch_size.max(1)) as usize;

    while !active_sccs.is_empty() {
        if let Some(max_iters) = config.max_demotions_per_block
            && demotions_applied >= max_iters as usize
        {
            // Hard DoS safety cap reached: collapse all remaining cyclic components directly
            // to MIP 605 §3.3.1 Default Order in linear time while preserving mandatory nonces
            // and single-opinion bucket chains.
            while let Some((scc_id, comp)) = active_sccs.pop() {
                let blame_cnode = select_single_comp_victim(&comp, &graph, &rows, &default_rank)?;
                graph.collapse_scc_to_default_order(
                    &comp,
                    blame_cnode,
                    config.cycle_policy,
                    &mut demotion_count,
                    &mut scratch.blames,
                );
                for &(d_tx_idx, blame_tx_idx) in &scratch.blames {
                    last_demotion_info[d_tx_idx as usize] = Some((scc_id, blame_tx_idx));
                }
                sccs_fallback_collapsed += 1;
            }
            break;
        }

        let comp_idx = select_demotion_victims(
            &active_sccs,
            &graph,
            &rows,
            &default_rank,
            batch_size,
            &mut victim_roots,
        )?;
        let (scc_id, comp) = active_sccs.swap_remove(comp_idx);

        graph.apply_demotion(
            &comp,
            &victim_roots,
            config.cycle_policy,
            &mut demotion_count,
            &mut scratch,
        )?;
        demotions_applied += 1;
        for &(d_tx_idx, blame_tx_idx) in &scratch.blames {
            last_demotion_info[d_tx_idx as usize] = Some((scc_id, blame_tx_idx));
        }

        sub_sccs.clear();
        tarjan.find_cyclic_subset(
            graph.num_cnodes(),
            &scratch.rest_set,
            |v, out| graph.push_scc_neighbors(v, out),
            &mut sub_sccs,
        );
        tarjan.find_cyclic_subset(
            graph.num_cnodes(),
            &scratch.d_set,
            |v, out| graph.push_scc_neighbors(v, out),
            &mut sub_sccs,
        );
        for sub in sub_sccs.drain(..) {
            active_sccs.push((scc_id, sub));
        }
    }

    // 5. MIP 605 §3.3.6 Completion via Kahn's topological sort using Default Order.
    let raw_order = graph.kahn_complete(&default_rank)?;
    let mut raw_pos = vec![0u32; n];
    for (pos, &tx_idx) in raw_order.iter().enumerate() {
        raw_pos[tx_idx as usize] =
            u32::try_from(pos).map_err(|_| ApesError::BatchTooLarge { len: n })?;
    }
    let has_unanimity = graph.surviving_unanimity_flags();

    // 6. Enforce optional stale/gap nonce aborts, demotion guardrails, and segment cascades.
    let mut executed_indices: Vec<u32> = Vec::with_capacity(n);
    let mut executed_mask = vec![false; n];
    let mut aborted: Vec<AbortedTx> = Vec::new();
    let mut earliest_aborted_in_group: BTreeMap<u32, u64> = BTreeMap::new();

    for &tx_idx in &raw_order {
        let ti = tx_idx as usize;
        let tx = &txs[ti];
        let nonce_group = nonces.group_of(ti);

        // 6a. Stale nonces (`actual < base_nonce` from a lagging Cadence proposer):
        //     when `abort_on_nonce_gap` is enabled, drop cleanly without poisoning the
        //     sender's separate live `>= base_nonce` group!
        if config.abort_on_nonce_gap
            && let Some((min_valid_nonce, actual_nonce)) = nonces.stale_for_tx[ti]
        {
            if let Some(gid) = nonce_group {
                earliest_aborted_in_group.entry(gid).or_insert(actual_nonce);
            }
            aborted.push(AbortedTx {
                tx_id: tx.tx_id.clone(),
                reason: AbortReason::StaleNonce {
                    min_valid_nonce,
                    actual_nonce,
                },
            });
            continue;
        }

        // 6b. If an earlier transaction in the same nonce-chain segment already aborted,
        //     cascade-abort higher nonces in that segment.
        if let (Some(gid), Some(actual_nonce)) = (nonce_group, tx.nonce)
            && let Some(&pred_nonce) = earliest_aborted_in_group.get(&gid)
            && pred_nonce < actual_nonce
        {
            aborted.push(AbortedTx {
                tx_id: tx.tx_id.clone(),
                reason: AbortReason::NoncePredecessorAborted {
                    predecessor_nonce: pred_nonce,
                    actual_nonce,
                },
            });
            continue;
        }

        // 6c. If `abort_on_nonce_gap` is enabled and this transaction has a missing
        //     predecessor across slots or intra-batch, abort cleanly.
        if config.abort_on_nonce_gap
            && let Some((expected_nonce, actual_nonce)) = nonces.gap_for_tx[ti]
        {
            if let Some(gid) = nonce_group {
                earliest_aborted_in_group.entry(gid).or_insert(actual_nonce);
            }
            aborted.push(AbortedTx {
                tx_id: tx.tx_id.clone(),
                reason: AbortReason::MissingNoncePredecessor {
                    expected_nonce,
                    actual_nonce,
                },
            });
            continue;
        }

        // 6d. Evaluate optional demotion/staleness guardrail at the candidate execution rank.
        let candidate_rank = u32::try_from(executed_indices.len())
            .map_err(|_| ApesError::BatchTooLarge { len: n })?;
        if config.enable_guardrails
            && let Some(reason) = tx.guardrail.check_with_default_rank(
                demotion_count[ti],
                default_rank[ti],
                candidate_rank,
            )
        {
            if let (Some(gid), Some(nc)) = (nonce_group, tx.nonce) {
                earliest_aborted_in_group.entry(gid).or_insert(nc);
            }
            aborted.push(AbortedTx {
                tx_id: tx.tx_id.clone(),
                reason,
            });
            continue;
        }

        executed_mask[ti] = true;
        executed_indices.push(tx_idx);
    }

    let edges = graph.export_dag_edges(&raw_pos, &executed_mask);

    // 7. Optional conflict-aware parallel wave and lane partitioning.
    let (waves, lanes, tx_wave, tx_lane) = if config.partition_lanes {
        partition_waves_and_lanes(txs, &raw_order, &executed_indices, &executed_mask, &edges)?
    } else {
        (Vec::new(), Vec::new(), vec![0u32; n], vec![None; n])
    };

    // 8. Assemble nodes, execution_order, and deterministic receipts.
    let nodes: Vec<TxId> = txs.iter().map(|t| t.tx_id.clone()).collect();
    let mut execution_order = Vec::with_capacity(executed_indices.len());
    let mut receipts = Vec::with_capacity(executed_indices.len());

    for (rank_usize, &tx_idx) in executed_indices.iter().enumerate() {
        let ti = tx_idx as usize;
        let execution_rank =
            u32::try_from(rank_usize).map_err(|_| ApesError::BatchTooLarge { len: n })?;
        let tx = &txs[ti];
        let (reason, provenance) = if tx.is_wildcard() {
            (OrderingReason::Wildcard, SequencingProvenance::Wildcard)
        } else if let Some((scc_id, blame_idx)) = last_demotion_info[ti] {
            (
                OrderingReason::CycleDemoted,
                SequencingProvenance::CycleDemoted {
                    scc_id,
                    blame_tx: txs[blame_idx as usize].tx_id.clone(),
                },
            )
        } else if let Some(wc_pred_idx) = nonces.wildcard_pred_tx[ti] {
            (
                OrderingReason::FeeTieBreak,
                SequencingProvenance::WildcardDeferred {
                    wildcard_predecessor: txs[wc_pred_idx as usize].tx_id.clone(),
                },
            )
        } else if has_unanimity[ti] {
            (OrderingReason::Unanimous, SequencingProvenance::Unanimous)
        } else {
            (
                OrderingReason::FeeTieBreak,
                SequencingProvenance::FeeTieBreak,
            )
        };
        let displaced = execution_rank > default_rank[ti];
        let status_byte = DecodedReceiptStatusByte::encode(&provenance, displaced);

        execution_order.push(tx.tx_id.clone());
        receipts.push(TxSequencingReceipt {
            tx_id: tx.tx_id.clone(),
            execution_rank,
            reason,
            provenance,
            status_byte,
            demotion_count: demotion_count[ti],
            wave: tx_wave[ti],
            lane: tx_lane[ti],
        });
    }

    Ok(ResolvedDag {
        nodes,
        edges,
        execution_order,
        receipts,
        aborted,
        nonce_gaps: nonces.nonce_gaps,
        stale_nonces: nonces.stale_nonces,
        waves,
        lanes,
        sccs_detected,
        demotions_applied,
        sccs_fallback_collapsed,
    })
}

fn comp_min_default_rank(comp: &[u32], graph: &CondensedGraph, default_rank: &[u32]) -> u32 {
    let mut best = u32::MAX;
    for &cnode in comp {
        if graph.is_bucket(cnode) {
            if let Some(&first_tx) = graph.buckets[cnode as usize].members.first() {
                best = best.min(default_rank[first_tx as usize]);
            }
        } else {
            let tx_idx = graph.explicit_txs[graph.explicit_idx(cnode)];
            best = best.min(default_rank[tx_idx as usize]);
        }
    }
    best
}

fn select_single_comp_victim(
    comp: &[u32],
    graph: &CondensedGraph,
    rows: &RowArena,
    default_rank: &[u32],
) -> ApesResult<u32> {
    let mut best_first: Option<(u32, u32)> = None;
    for &v in comp {
        if graph.is_bucket(v) {
            continue;
        }
        let tx_idx = graph.explicit_txs[graph.explicit_idx(v)];
        if rows.row(tx_idx).len() >= 2 {
            let dr = default_rank[tx_idx as usize];
            if best_first.is_none_or(|(bdr, _)| dr > bdr) {
                best_first = Some((dr, v));
            }
        }
    }
    if let Some((_, v)) = best_first {
        return Ok(v);
    }

    let mut best_second: Option<(u32, u32)> = None;
    for &v in comp {
        if let Some(pred_cnode) = graph.explicit_nonce_pred_cnode(v)
            && comp.binary_search(&pred_cnode).is_ok()
        {
            let tx_idx = graph.explicit_txs[graph.explicit_idx(v)];
            let dr = default_rank[tx_idx as usize];
            if best_second.is_none_or(|(bdr, _)| dr > bdr) {
                best_second = Some((dr, v));
            }
        }
    }
    if let Some((_, v)) = best_second {
        return Ok(v);
    }

    Err(ApesError::DagInvariant(
        "cyclic component contained neither a multi-opinion tx nor an intra-SCC nonce edge"
            .to_owned(),
    ))
}

/// Selects the target component index and populates `out_victims` with `1..=batch_size`
/// root victims in descending `default_rank` (lowest in MIP 605 §3.3.1 Default Order first).
///
/// When `batch_size <= 1` or the component has `< 6` multi-opinion candidates, `out_victims`
/// receives the single exact MIP 605 §3.3.5 victim.
fn select_demotion_victims(
    active_sccs: &[(u32, Vec<u32>)],
    graph: &CondensedGraph,
    rows: &RowArena,
    default_rank: &[u32],
    batch_size: usize,
    out_victims: &mut Vec<u32>,
) -> ApesResult<usize> {
    out_victims.clear();
    let (ci, primary) = select_demotion_victim(active_sccs, graph, rows, default_rank)?;
    if batch_size <= 1 {
        out_victims.push(primary);
        return Ok(ci);
    }

    let comp = &active_sccs[ci].1;
    let mut first_pref: Vec<(u32, u32)> = Vec::new();
    for &v in comp {
        if graph.is_bucket(v) {
            continue;
        }
        let tx_idx = graph.explicit_txs[graph.explicit_idx(v)];
        if rows.row(tx_idx).len() >= 2 {
            first_pref.push((default_rank[tx_idx as usize], v));
        }
    }

    if !first_pref.is_empty() {
        let limit = batch_size.min((first_pref.len() / 3).max(1));
        if limit <= 1 {
            out_victims.push(primary);
            return Ok(ci);
        }
        first_pref.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        for &(_, v) in first_pref.iter().take(limit) {
            out_victims.push(v);
        }
        return Ok(ci);
    }

    let mut second_pref: Vec<(u32, u32)> = Vec::new();
    for &v in comp {
        if let Some(pred_cnode) = graph.explicit_nonce_pred_cnode(v)
            && comp.binary_search(&pred_cnode).is_ok()
        {
            let tx_idx = graph.explicit_txs[graph.explicit_idx(v)];
            second_pref.push((default_rank[tx_idx as usize], v));
        }
    }
    if second_pref.is_empty() {
        return Err(ApesError::DagInvariant(
            "cyclic component contained neither a multi-opinion tx nor an intra-SCC nonce edge"
                .to_owned(),
        ));
    }
    let limit = batch_size.min((second_pref.len() / 2).max(1));
    if limit <= 1 {
        out_victims.push(primary);
        return Ok(ci);
    }
    second_pref.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    for &(_, v) in second_pref.iter().take(limit) {
        out_victims.push(v);
    }
    Ok(ci)
}

/// Selects `(component_index, victim_cnode)` across all currently cyclic components using
/// MIP 605 §3.3.5 fair Default Order selection (both policies select the same victim;
/// `AsymmetricCycleBlame` differs by stripping `D`'s outgoing priority-laundering trampolines
/// in `CondensedGraph::apply_demotion`, avoiding false positives on legitimate multi-hop routers).
fn select_demotion_victim(
    active_sccs: &[(u32, Vec<u32>)],
    graph: &CondensedGraph,
    rows: &RowArena,
    default_rank: &[u32],
) -> ApesResult<(usize, u32)> {
    // First preference: multi-opinion transaction (`row.len() >= 2`) lowest in Default Order.
    let mut best_first: Option<(u32, usize, u32)> = None;
    for (ci, (_, comp)) in active_sccs.iter().enumerate() {
        for &v in comp {
            if graph.is_bucket(v) {
                continue;
            }
            let tx_idx = graph.explicit_txs[graph.explicit_idx(v)];
            if rows.row(tx_idx).len() >= 2 {
                let dr = default_rank[tx_idx as usize];
                if best_first.is_none_or(|(best_dr, _, _)| dr > best_dr) {
                    best_first = Some((dr, ci, v));
                }
            }
        }
    }
    if let Some((_, ci, v)) = best_first {
        return Ok((ci, v));
    }

    // Second preference (MIP 605 §3.3.5): transaction in a cyclic component whose nonce
    // predecessor belongs to the same cyclic component, lowest in Default Order.
    let mut best_second: Option<(u32, usize, u32)> = None;
    for (ci, (_, comp)) in active_sccs.iter().enumerate() {
        for &v in comp {
            if let Some(pred_cnode) = graph.explicit_nonce_pred_cnode(v)
                && comp.binary_search(&pred_cnode).is_ok()
            {
                let tx_idx = graph.explicit_txs[graph.explicit_idx(v)];
                let dr = default_rank[tx_idx as usize];
                if best_second.is_none_or(|(best_dr, _, _)| dr > best_dr) {
                    best_second = Some((dr, ci, v));
                }
            }
        }
    }
    if let Some((_, ci, v)) = best_second {
        return Ok((ci, v));
    }

    Err(ApesError::DagInvariant(
        "cyclic component contained neither a multi-opinion tx nor an intra-SCC nonce edge"
            .to_owned(),
    ))
}

type PartitionedSchedule = (Vec<Vec<TxId>>, Vec<Vec<TxId>>, Vec<u32>, Vec<Option<u32>>);

/// Partitions executed transactions into conflict-free parallel execution `waves` and `lanes`.
fn partition_waves_and_lanes(
    txs: &[SequencedTx],
    raw_order: &[u32],
    executed_indices: &[u32],
    executed_mask: &[bool],
    edges: &[DagEdge],
) -> ApesResult<PartitionedSchedule> {
    let n = txs.len();
    if executed_indices.is_empty() {
        return Ok((Vec::new(), Vec::new(), vec![0u32; n], vec![None; n]));
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in edges {
        adj[e.from.as_usize()].push(e.to.as_usize());
    }

    let mut min_wave = vec![0u32; n];
    let mut tx_wave = vec![0u32; n];
    let mut last_sender_wave: BTreeMap<&SenderId, u32> = BTreeMap::new();
    let mut last_app_wave: BTreeMap<&AppId, u32> = BTreeMap::new();
    let mut wildcard_floor_wave: u32 = 0;
    let mut max_wave_assigned: u32 = 0;
    let mut any_assigned = false;

    for &tx_idx in raw_order {
        let u = tx_idx as usize;
        if !executed_mask[u] {
            let forward = min_wave[u];
            for &v in &adj[u] {
                if min_wave[v] < forward {
                    min_wave[v] = forward;
                }
            }
            continue;
        }

        let tx = &txs[u];
        let mut w = min_wave[u].max(wildcard_floor_wave);
        if tx.is_wildcard() {
            if any_assigned {
                w = w.max(max_wave_assigned + 1);
            }
        } else {
            if let Some(&sw) = last_sender_wave.get(&tx.sender) {
                w = w.max(sw + 1);
            }
            for entry in tx.interactions.entries() {
                if let Some(&aw) = last_app_wave.get(&entry.app_id) {
                    w = w.max(aw + 1);
                }
            }
        }

        tx_wave[u] = w;
        if !any_assigned || w > max_wave_assigned {
            max_wave_assigned = w;
            any_assigned = true;
        }
        last_sender_wave.insert(&tx.sender, w);
        for entry in tx.interactions.entries() {
            last_app_wave.insert(&entry.app_id, w);
        }
        if tx.is_wildcard() {
            wildcard_floor_wave = w + 1;
        }

        let next_w = w + 1;
        for &v in &adj[u] {
            if min_wave[v] < next_w {
                min_wave[v] = next_w;
            }
        }
    }

    let num_waves = (max_wave_assigned as usize) + 1;
    let mut waves: Vec<Vec<TxId>> = vec![Vec::new(); num_waves];
    let mut lanes: Vec<Vec<TxId>> = Vec::new();
    let mut lane_last_wave: Vec<u32> = Vec::new();
    let mut app_lane_affinity: BTreeMap<&AppId, usize> = BTreeMap::new();
    let mut tx_lane: Vec<Option<u32>> = vec![None; n];

    for &tx_idx in executed_indices {
        let u = tx_idx as usize;
        let tx = &txs[u];
        let w = tx_wave[u];
        waves[w as usize].push(tx.tx_id.clone());

        let primary_app = tx.interactions.entries().first().map(|e| &e.app_id);
        let preferred = primary_app
            .and_then(|app| app_lane_affinity.get(app).copied())
            .filter(|&l| lane_last_wave[l] < w);

        let chosen_lane = if let Some(l) = preferred {
            l
        } else if let Some(l) = lane_last_wave.iter().position(|&lw| lw < w) {
            l
        } else {
            let l = lanes.len();
            lanes.push(Vec::new());
            lane_last_wave.push(0);
            l
        };

        lane_last_wave[chosen_lane] = w;
        lanes[chosen_lane].push(tx.tx_id.clone());
        if let Some(app) = primary_app {
            app_lane_affinity.entry(app).or_insert(chosen_lane);
        }
        let lane_u32 = u32::try_from(chosen_lane)
            .map_err(|_| ApesError::BatchTooLarge { len: lanes.len() })?;
        tx_lane[u] = Some(lane_u32);
    }

    Ok((waves, lanes, tx_wave, tx_lane))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::config::CycleResolutionPolicy;
    use crate::dag::{DagEdgeKind, NonceGapTx};
    use crate::interaction::{AppInteraction, DeclaredMethod, InteractionDeclaration};
    use crate::primitives::{DenseTxIndex, MethodId, PriorityFee, Score};
    use crate::scoring::{AppPreferences, MethodMatcher, ScoringClause};
    use crate::tx::DemotionGuardrail;

    fn app(n: u64) -> AppId {
        AppId::from_u64(n)
    }

    fn decl(entries: &[(u64, u64)]) -> InteractionDeclaration {
        InteractionDeclaration::Declared(
            entries
                .iter()
                .map(|&(a, param)| AppInteraction {
                    app_id: app(a),
                    methods: vec![DeclaredMethod::new(MethodId::from_u32(1), param)],
                })
                .collect(),
        )
    }

    fn make_tx(
        id: u64,
        idx: u32,
        sender: u64,
        nonce: Option<u64>,
        fee: u128,
        interactions: InteractionDeclaration,
    ) -> SequencedTx {
        SequencedTx {
            tx_id: TxId::from_u64(id),
            tx_index: idx,
            sender: SenderId::from_u64(sender),
            nonce,
            priority_fee: PriorityFee(fee),
            interactions,
            guardrail: DemotionGuardrail::default(),
        }
    }

    fn linear_registry(app_ids: &[u64]) -> ApesResult<PreferenceRegistry> {
        let mut reg = PreferenceRegistry::new();
        for &a in app_ids {
            reg.register(AppPreferences::new(
                app(a),
                1_000_000,
                vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
            ))?;
        }
        Ok(reg)
    }

    type OracleOutput = (Vec<TxId>, Vec<(OrderingReason, u32)>);

    /// Reference O(N^3) pairwise matrix implementation of MIP 605 §§3.3.1–3.3.6 (and
    /// fair `AsymmetricCycleBlame` trampoline stripping) with zero twin-bucket condensation.
    fn bruteforce_mip605_oracle(
        registry: &PreferenceRegistry,
        txs: &[SequencedTx],
        policy: CycleResolutionPolicy,
    ) -> ApesResult<OracleOutput> {
        let n = txs.len();
        if n == 0 {
            return Ok((Vec::new(), Vec::new()));
        }

        let mut nonce_edge = vec![vec![false; n]; n];
        let mut nonce_pred_imm: Vec<Option<usize>> = vec![None; n];
        let mut is_nonce_pred = vec![vec![false; n]; n];
        let mut is_wildcard_succ = vec![false; n];

        let mut by_sender: BTreeMap<&SenderId, Vec<(u64, usize)>> = BTreeMap::new();
        for (i, tx) in txs.iter().enumerate() {
            if let Some(nc) = tx.nonce {
                by_sender.entry(&tx.sender).or_default().push((nc, i));
            }
        }
        for chain in by_sender.values_mut() {
            chain.sort_unstable_by_key(|&(nc, _)| nc);
            let mut seen_wc = false;
            for p in 0..chain.len() {
                let u = chain[p].1;
                if seen_wc {
                    is_wildcard_succ[u] = true;
                }
                if txs[u].is_wildcard() {
                    seen_wc = true;
                }
                if p > 0 {
                    let prev = chain[p - 1].1;
                    nonce_edge[prev][u] = true;
                    nonce_pred_imm[u] = Some(prev);
                }
                for &(_, v) in &chain[(p + 1)..] {
                    is_nonce_pred[u][v] = true;
                }
            }
        }

        let mut placed_default = vec![false; n];
        let mut default_rank = vec![0u32; n];
        for step in 0..n {
            let mut best: Option<usize> = None;
            for i in 0..n {
                if placed_default[i] {
                    continue;
                }
                if let Some(p) = nonce_pred_imm[i]
                    && !placed_default[p]
                {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some(b) => {
                        let ki = (txs[i].is_wildcard(), txs[i].tie_break_key());
                        let kb = (txs[b].is_wildcard(), txs[b].tie_break_key());
                        ki < kb
                    }
                };
                if better {
                    best = Some(i);
                }
            }
            let Some(chosen) = best else {
                return Err(ApesError::DagInvariant("oracle default order stuck".into()));
            };
            placed_default[chosen] = true;
            default_rank[chosen] =
                u32::try_from(step).map_err(|_| ApesError::BatchTooLarge { len: n })?;
        }

        let mut rows: Vec<BTreeMap<AppId, Score>> = Vec::with_capacity(n);
        for (i, tx) in txs.iter().enumerate() {
            if tx.is_wildcard() || is_wildcard_succ[i] {
                rows.push(BTreeMap::new());
            } else {
                rows.push(registry.score_tx(tx, false)?);
            }
        }

        let mut unanim = vec![vec![false; n]; n];
        for i in 0..n {
            for j in 0..n {
                if i == j || rows[i].is_empty() || rows[j].is_empty() {
                    continue;
                }
                let mut shared = false;
                let mut all_ge = true;
                let mut any_gt = false;
                for (app_id, &si) in &rows[i] {
                    if let Some(&sj) = rows[j].get(app_id) {
                        shared = true;
                        if si < sj {
                            all_ge = false;
                            break;
                        }
                        if si > sj {
                            any_gt = true;
                        }
                    }
                }
                if shared && all_ge && any_gt && !is_nonce_pred[j][i] {
                    unanim[i][j] = true;
                }
            }
        }

        let mut fallback = vec![vec![false; n]; n];
        let mut demotions = vec![0u32; n];
        loop {
            let mut reach = vec![vec![false; n]; n];
            for i in 0..n {
                for j in 0..n {
                    reach[i][j] = unanim[i][j] || nonce_edge[i][j] || fallback[i][j];
                }
            }
            for k in 0..n {
                for i in 0..n {
                    for j in 0..n {
                        if reach[i][k] && reach[k][j] {
                            reach[i][j] = true;
                        }
                    }
                }
            }

            let mut visited = vec![false; n];
            let mut sccs: Vec<Vec<usize>> = Vec::new();
            for i in 0..n {
                if visited[i] {
                    continue;
                }
                let mut comp = Vec::new();
                for j in 0..n {
                    if i == j || (reach[i][j] && reach[j][i]) {
                        visited[j] = true;
                        comp.push(j);
                    }
                }
                if comp.len() >= 2 {
                    sccs.push(comp);
                }
            }
            if sccs.is_empty() {
                break;
            }

            // Fair MIP 605 §3.3.5 victim selection (First Preference -> Second Preference).
            let mut best_first: Option<(u32, usize, usize)> = None;
            for (ci, comp) in sccs.iter().enumerate() {
                for &v in comp {
                    if rows[v].len() >= 2 {
                        let dr = default_rank[v];
                        if best_first.is_none_or(|(bdr, _, _)| dr > bdr) {
                            best_first = Some((dr, ci, v));
                        }
                    }
                }
            }
            let chosen = best_first.map(|(_, ci, v)| (ci, v)).or_else(|| {
                let mut best: Option<(u32, usize, usize)> = None;
                for (ci, comp) in sccs.iter().enumerate() {
                    for &v in comp {
                        if let Some(p) = nonce_pred_imm[v]
                            && comp.contains(&p)
                        {
                            let dr = default_rank[v];
                            if best.is_none_or(|(bdr, _, _)| dr > bdr) {
                                best = Some((dr, ci, v));
                            }
                        }
                    }
                }
                best.map(|(_, ci, v)| (ci, v))
            });

            let Some((ci, d)) = chosen else {
                return Err(ApesError::DagInvariant(
                    "oracle found unbreakable SCC".into(),
                ));
            };
            let comp = &sccs[ci];
            let d_set: BTreeSet<usize> = comp
                .iter()
                .copied()
                .filter(|&v| v == d || is_nonce_pred[d][v])
                .collect();
            let rest: Vec<usize> = comp
                .iter()
                .copied()
                .filter(|v| !d_set.contains(v))
                .collect();

            if matches!(policy, CycleResolutionPolicy::AsymmetricCycleBlame) {
                let d_chain: BTreeSet<usize> =
                    (0..n).filter(|&v| v == d || is_nonce_pred[d][v]).collect();
                for &cv in &d_chain {
                    for (w, cell) in unanim[cv].iter_mut().enumerate() {
                        if !d_chain.contains(&w) {
                            *cell = false;
                        }
                    }
                }
            }

            for &dv in &d_set {
                demotions[dv] += 1;
                for &rv in &rest {
                    unanim[dv][rv] = false;
                    unanim[rv][dv] = false;
                    fallback[rv][dv] = true;
                }
            }
        }

        let mut placed = vec![false; n];
        let mut exec_order = Vec::with_capacity(n);
        let mut receipts = Vec::with_capacity(n);
        for _ in 0..n {
            let mut best: Option<usize> = None;
            for v in 0..n {
                if placed[v] {
                    continue;
                }
                let ready = (0..n)
                    .all(|u| placed[u] || !(unanim[u][v] || nonce_edge[u][v] || fallback[u][v]));
                if !ready {
                    continue;
                }
                if best.is_none_or(|b| default_rank[v] < default_rank[b]) {
                    best = Some(v);
                }
            }
            let Some(chosen) = best else {
                return Err(ApesError::DagInvariant("oracle Kahn stuck".into()));
            };
            placed[chosen] = true;
            let has_surviving_unanim = (0..n).any(|w| unanim[chosen][w] || unanim[w][chosen]);
            let reason = if txs[chosen].is_wildcard() {
                OrderingReason::Wildcard
            } else if demotions[chosen] > 0 {
                OrderingReason::CycleDemoted
            } else if has_surviving_unanim {
                OrderingReason::Unanimous
            } else {
                OrderingReason::FeeTieBreak
            };
            exec_order.push(txs[chosen].tx_id.clone());
            receipts.push((reason, demotions[chosen]));
        }

        Ok((exec_order, receipts))
    }

    #[test]
    fn degenerate_empty_single_and_all_wildcards() -> ApesResult<()> {
        let reg = linear_registry(&[1, 2])?;
        let cfg = EngineConfig::default();

        let empty = resolve(&reg, &[], &cfg)?;
        empty.check_invariants()?;
        assert!(empty.execution_order.is_empty());

        let single = [make_tx(1, 0, 1, None, 10, decl(&[(1, 5)]))];
        let single_dag = resolve(&reg, &single, &cfg)?;
        single_dag.check_invariants()?;
        assert_eq!(single_dag.execution_order, vec![TxId::from_u64(1)]);
        assert_eq!(single_dag.receipts[0].reason, OrderingReason::FeeTieBreak);

        let wildcards = [
            make_tx(1, 0, 1, None, 5, InteractionDeclaration::Wildcard),
            make_tx(2, 1, 2, None, 20, InteractionDeclaration::Wildcard),
        ];
        let wc_dag = resolve(&reg, &wildcards, &cfg)?;
        wc_dag.check_invariants()?;
        assert_eq!(
            wc_dag.execution_order,
            vec![TxId::from_u64(2), TxId::from_u64(1)]
        );
        assert!(
            wc_dag
                .receipts
                .iter()
                .all(|r| r.reason == OrderingReason::Wildcard)
        );
        Ok(())
    }

    #[test]
    fn unanimity_agreement_disagreement_and_ties() -> ApesResult<()> {
        let reg = linear_registry(&[1, 2])?;
        let cfg = EngineConfig::default();

        let agree = [
            make_tx(1, 0, 1, None, 500, decl(&[(1, 10), (2, 10)])),
            make_tx(2, 1, 2, None, 1, decl(&[(1, 10), (2, 20)])),
        ];
        let d = resolve(&reg, &agree, &cfg)?;
        d.check_invariants()?;
        assert_eq!(
            d.execution_order,
            vec![TxId::from_u64(2), TxId::from_u64(1)]
        );
        assert_eq!(d.receipts[0].reason, OrderingReason::Unanimous);
        assert_eq!(d.receipts[1].reason, OrderingReason::Unanimous);

        let disagree = [
            make_tx(1, 0, 1, None, 1, decl(&[(1, 100), (2, 0)])),
            make_tx(2, 1, 2, None, 50, decl(&[(1, 0), (2, 100)])),
        ];
        let d = resolve(&reg, &disagree, &cfg)?;
        d.check_invariants()?;
        assert_eq!(
            d.execution_order,
            vec![TxId::from_u64(2), TxId::from_u64(1)]
        );
        assert_eq!(d.receipts[0].reason, OrderingReason::FeeTieBreak);

        let tied = [
            make_tx(1, 0, 1, None, 10, decl(&[(1, 42)])),
            make_tx(2, 1, 2, None, 99, decl(&[(1, 42)])),
        ];
        let d = resolve(&reg, &tied, &cfg)?;
        d.check_invariants()?;
        assert_eq!(
            d.execution_order,
            vec![TxId::from_u64(2), TxId::from_u64(1)]
        );
        assert_eq!(d.receipts[0].reason, OrderingReason::FeeTieBreak);
        Ok(())
    }

    #[test]
    fn three_app_cycle_demotes_lowest_fee_multi_opinion_tx() -> ApesResult<()> {
        let reg = linear_registry(&[1, 2, 3])?;
        let txs = [
            make_tx(1, 0, 1, None, 50, decl(&[(1, 0), (2, 100)])),
            make_tx(2, 1, 2, None, 40, decl(&[(2, 0), (3, 100)])),
            make_tx(3, 2, 3, None, 1, decl(&[(3, 0), (1, 100)])),
        ];
        let dag = resolve(&reg, &txs, &EngineConfig::default())?;
        dag.check_invariants()?;
        assert_eq!(dag.sccs_detected, 1);
        assert_eq!(dag.demotions_applied, 1);
        assert_eq!(
            dag.execution_order,
            vec![TxId::from_u64(1), TxId::from_u64(2), TxId::from_u64(3)]
        );
        assert_eq!(dag.receipts[2].reason, OrderingReason::CycleDemoted);
        assert_eq!(dag.receipts[2].demotion_count, 1);
        Ok(())
    }

    #[test]
    fn mip605_figure6_helper_cycle_attack_and_asymmetric_blame_defense() -> ApesResult<()> {
        let reg = linear_registry(&[1, 2, 3, 4, 5])?;

        let victim_x = make_tx(1, 0, 10, None, 100, decl(&[(1, 0)]));
        let phantom_c = make_tx(2, 1, 20, None, 0, decl(&[(1, 100), (2, 0)]));
        let attacker_y = make_tx(3, 2, 21, None, 2, decl(&[(1, 0), (3, 100)]));
        let helper_h = make_tx(4, 3, 22, None, 2, decl(&[(2, 100), (3, 0)]));

        let batch = [
            victim_x.clone(),
            phantom_c.clone(),
            attacker_y.clone(),
            helper_h.clone(),
        ];

        let rank_of = |dag: &ResolvedDag, id: u64| {
            dag.execution_order
                .iter()
                .position(|t| t == &TxId::from_u64(id))
        };

        // 1. Baseline MIP 605 reproduces Figure 6 exploit (`y` front-runs `x`).
        let baseline = resolve(&reg, &batch, &EngineConfig::default())?;
        baseline.check_invariants()?;
        assert!(rank_of(&baseline, 3) < rank_of(&baseline, 2));
        assert!(rank_of(&baseline, 2) < rank_of(&baseline, 1));

        // 2. AsymmetricCycleBlame strips demoted `c`'s outgoing trampoline `c -> x`, so `x`
        //    (fee 100) beats `y` (fee 2).
        let defended_cfg = EngineConfig {
            cycle_policy: CycleResolutionPolicy::AsymmetricCycleBlame,
            ..EngineConfig::default()
        };
        let defended = resolve(&reg, &batch, &defended_cfg)?;
        defended.check_invariants()?;
        assert!(rank_of(&defended, 1) < rank_of(&defended, 3));

        // 3. Sybil-padded Figure 6 (single-opinion traffic added on Z1 and Z2): still defeated.
        let sybil_batch = [
            victim_x.clone(),
            phantom_c,
            attacker_y,
            helper_h,
            make_tx(5, 4, 23, None, 0, decl(&[(2, 50)])),
            make_tx(6, 5, 24, None, 0, decl(&[(3, 50)])),
        ];
        let sybil_defended = resolve(&reg, &sybil_batch, &defended_cfg)?;
        sybil_defended.check_invariants()?;
        assert!(rank_of(&sybil_defended, 1) < rank_of(&sybil_defended, 3));

        // 4. Multi-hop 4-helper bridge chain (M / Z1 -> Z2 -> Z3 -> Z4): still defeated.
        let multihop_batch = [
            victim_x,
            make_tx(2, 1, 20, None, 0, decl(&[(1, 100), (2, 0)])), // c on (M, Z1), fee 0
            make_tx(3, 2, 21, None, 2, decl(&[(1, 0), (5, 100)])), // y on (M, Z4), fee 2
            make_tx(4, 3, 22, None, 2, decl(&[(4, 0), (5, 0)])),   // unused noise
            make_tx(7, 4, 25, None, 2, decl(&[(5, 0), (4, 100)])), // h1: y -> h1 on Z4
            make_tx(8, 5, 26, None, 2, decl(&[(4, 0), (3, 100)])), // h2: h1 -> h2 on Z3
            make_tx(9, 6, 27, None, 2, decl(&[(3, 0), (2, 100)])), // h3: h2 -> h3 on Z2, h3 -> c on Z1
        ];
        let mh_baseline = resolve(&reg, &multihop_batch, &EngineConfig::default())?;
        mh_baseline.check_invariants()?;
        assert!(rank_of(&mh_baseline, 3) < rank_of(&mh_baseline, 1)); // exploit succeeds in baseline

        let mh_defended = resolve(&reg, &multihop_batch, &defended_cfg)?;
        mh_defended.check_invariants()?;
        assert!(rank_of(&mh_defended, 1) < rank_of(&mh_defended, 3)); // defeated by AsymmetricCycleBlame
        Ok(())
    }

    #[test]
    fn audit1_cadence_missing_predecessor_gaps_and_guardrail_abort_cascade() -> ApesResult<()> {
        let reg = linear_registry(&[1, 2, 3])?;

        // Sender 10 has on-chain base nonce = 5, but `tx_a` (nonce 5) missed this Cadence slot;
        // only `tx_b` (nonce 6, high score 1_000 on app 1) arrived.
        // Sender 20 has `nonce = 10` (tx 2) and `nonce = 12` (tx 3, gap at 11!) and `nonce = 13` (tx 4).
        // Sender 30 has contiguous `nonce = 0` (tx 5, low score 10 on app 1).
        let txs = [
            make_tx(1, 0, 10, Some(6), 50, decl(&[(1, 1_000)])),
            make_tx(2, 1, 20, Some(10), 40, decl(&[(2, 50)])),
            make_tx(3, 2, 20, Some(12), 30, decl(&[(2, 10)])),
            make_tx(4, 3, 20, Some(13), 20, decl(&[(2, 5)])),
            make_tx(5, 4, 30, Some(0), 10, decl(&[(1, 10)])),
        ];
        let mut base_nonces = BTreeMap::new();
        base_nonces.insert(SenderId::from_u64(10), 5);
        base_nonces.insert(SenderId::from_u64(30), 0);

        // Mode A (`abort_on_nonce_gap = false`): tracks all 3 gap txs (tx 1 missing 5, tx 3 & 4
        // missing 11), never panics, and only emits `DagEdgeKind::Nonce` between present batch
        // endpoints (`tx 2 -> tx 3` and `tx 3 -> tx 4`).
        let tracked = resolve_with_base_nonces(&reg, &txs, &EngineConfig::default(), &base_nonces)?;
        tracked.check_invariants()?;
        assert_eq!(
            tracked.nonce_gaps,
            vec![
                NonceGapTx {
                    tx_id: TxId::from_u64(1),
                    sender: SenderId::from_u64(10),
                    expected_nonce: 5,
                    actual_nonce: 6,
                },
                NonceGapTx {
                    tx_id: TxId::from_u64(3),
                    sender: SenderId::from_u64(20),
                    expected_nonce: 11,
                    actual_nonce: 12,
                },
                NonceGapTx {
                    tx_id: TxId::from_u64(4),
                    sender: SenderId::from_u64(20),
                    expected_nonce: 11,
                    actual_nonce: 13,
                },
            ]
        );
        let nonce_edges: Vec<(u32, u32)> = tracked
            .edges
            .iter()
            .filter(|e| e.kind == DagEdgeKind::Nonce)
            .map(|e| (e.from.0, e.to.0))
            .collect();
        assert_eq!(nonce_edges, vec![(1, 2), (2, 3)]);

        // Mode B (`abort_on_nonce_gap = true`): gap txs (1, 3, 4) abort cleanly with
        // `MissingNoncePredecessor` and their unanimity links are pruned so tx 5 (valid!) is
        // unaffected.
        let strict_gap_cfg = EngineConfig {
            abort_on_nonce_gap: true,
            partition_lanes: true,
            ..EngineConfig::default()
        };
        let aborted_dag = resolve_with_base_nonces(&reg, &txs, &strict_gap_cfg, &base_nonces)?;
        aborted_dag.check_invariants()?;
        assert_eq!(
            aborted_dag.execution_order,
            vec![TxId::from_u64(2), TxId::from_u64(5)]
        );
        assert_eq!(aborted_dag.aborted.len(), 3);
        assert!(matches!(
            aborted_dag.aborted[0].reason,
            AbortReason::MissingNoncePredecessor {
                expected_nonce: 5,
                actual_nonce: 6
            }
        ));

        // Mode C: Guardrail abort on `nonce = 0` cascades `NoncePredecessorAborted` to `nonce = 1, 2`.
        let mut c1 = make_tx(101, 0, 1, None, 50, decl(&[(1, 0), (2, 100)]));
        let c2 = make_tx(102, 1, 2, None, 40, decl(&[(2, 0), (3, 100)]));
        let mut c3_n0 = make_tx(103, 2, 77, Some(0), 1, decl(&[(3, 0), (1, 100)]));
        c3_n0.guardrail.abort_on_demotion = true;
        c1.guardrail.abort_on_demotion = false;
        let c3_n1 = make_tx(104, 3, 77, Some(1), 500, decl(&[(1, 50)]));
        let c3_n2 = make_tx(105, 4, 77, Some(2), 500, decl(&[(1, 25)]));

        let cascade_dag = resolve(
            &reg,
            &[c1, c2, c3_n0, c3_n1, c3_n2],
            &EngineConfig {
                enable_guardrails: true,
                partition_lanes: true,
                ..EngineConfig::default()
            },
        )?;
        cascade_dag.check_invariants()?;
        assert_eq!(
            cascade_dag.execution_order,
            vec![TxId::from_u64(101), TxId::from_u64(102)]
        );
        assert_eq!(
            cascade_dag.aborted,
            vec![
                AbortedTx {
                    tx_id: TxId::from_u64(103),
                    reason: AbortReason::AbortedOnCycleDemotion { demotion_count: 1 },
                },
                AbortedTx {
                    tx_id: TxId::from_u64(104),
                    reason: AbortReason::NoncePredecessorAborted {
                        predecessor_nonce: 0,
                        actual_nonce: 1,
                    },
                },
                AbortedTx {
                    tx_id: TxId::from_u64(105),
                    reason: AbortReason::NoncePredecessorAborted {
                        predecessor_nonce: 0,
                        actual_nonce: 2,
                    },
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn audit2_bucket_gate_excludes_nonced_multi_declared_and_shatters_cyclic_singles()
    -> ApesResult<()> {
        let reg = linear_registry(&[1, 2, 3])?;

        // 1. Verify `CondensedGraph` bucket eligibility gate directly:
        //    - tx 0: pure un-nonced single-app => enters bucket
        //    - tx 1: single-app with `Some(nonce)` (even alone for its sender!) => explicit
        //    - tx 2: declares [registered app 1, unregistered app 99] (`row.len() == 1`,
        //            `entries().len() == 2`) => explicit (never masked in a single-app bucket!)
        let gate_txs = [
            make_tx(1, 0, 1, None, 10, decl(&[(1, 50)])),
            make_tx(2, 1, 2, Some(42), 10, decl(&[(1, 50)])),
            make_tx(3, 2, 3, None, 10, decl(&[(1, 50), (99, 50)])),
        ];
        let nonces = NonceInfo::build(&gate_txs, &BTreeMap::new())?;
        let dr = compute_default_ranks(&gate_txs, &nonces)?;
        let rows = RowArena::build(&reg, &gate_txs, &nonces, false, false, None)?;
        let g = CondensedGraph::build(&gate_txs, &nonces, &dr, &rows)?;
        assert!(g.is_bucket(g.tx_to_cnode[0]));
        assert!(!g.is_bucket(g.tx_to_cnode[1]));
        assert!(!g.is_bucket(g.tx_to_cnode[2]));

        // 2. Verify cyclic bucket shattering: two tied single-opinion txs `s_a` and `s_b`
        //    (both score 50 on app 1, no nonces) are trapped inside cycle
        //    `t1 -> {s_a, s_b} -> t3 -> t2 -> t1`, while `x_hi` (score 200) and `x_lo` (score 0)
        //    sit outside the cycle on app 1.
        let cyclic_singles = [
            make_tx(1, 0, 1, None, 0, decl(&[(1, 100), (2, 0)])), // t1 (lowest fee => demoted)
            make_tx(2, 1, 2, None, 40, decl(&[(2, 100), (3, 0)])), // t2
            make_tx(3, 2, 3, None, 30, decl(&[(1, 10), (3, 100)])), // t3
            make_tx(10, 3, 10, None, 25, decl(&[(1, 50)])),       // s_a (trapped in cycle!)
            make_tx(11, 4, 11, None, 15, decl(&[(1, 50)])),       // s_b (tied with s_a in cycle!)
            make_tx(12, 5, 12, None, 5, decl(&[(1, 200)])),       // x_hi (acyclic bucket above)
            make_tx(13, 6, 13, None, 500, decl(&[(1, 0)])),       // x_lo (acyclic bucket below)
        ];
        let dag = resolve(
            &reg,
            &cyclic_singles,
            &EngineConfig {
                partition_lanes: true,
                ..EngineConfig::default()
            },
        )?;
        dag.check_invariants()?;

        // Because `{s_a, s_b}` were shattered to explicit `DenseTxIndex` vertices (indices 3 & 4),
        // BOTH `3 -> 0` and `4 -> 0` appear as direct `CycleResolvedFallback` edges!
        assert!(dag.edges.contains(&DagEdge {
            from: DenseTxIndex(3),
            to: DenseTxIndex(0),
            kind: DagEdgeKind::CycleResolvedFallback,
        }));
        assert!(dag.edges.contains(&DagEdge {
            from: DenseTxIndex(4),
            to: DenseTxIndex(0),
            kind: DagEdgeKind::CycleResolvedFallback,
        }));

        let (oracle_order, oracle_receipts) = bruteforce_mip605_oracle(
            &reg,
            &cyclic_singles,
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
        )?;
        assert_eq!(dag.execution_order, oracle_order);
        let got_receipts: Vec<_> = dag
            .receipts
            .iter()
            .map(|r| (r.reason, r.demotion_count))
            .collect();
        assert_eq!(got_receipts, oracle_receipts);
        Ok(())
    }

    #[test]
    fn audit3_asymmetric_blame_no_false_positives_and_benign_order_preservation() -> ApesResult<()>
    {
        let reg = linear_registry(&[1, 2, 3])?;
        let asym_cfg = EngineConfig {
            cycle_policy: CycleResolutionPolicy::AsymmetricCycleBlame,
            partition_lanes: true,
            ..EngineConfig::default()
        };

        // 1. False-positive check: A legitimate user submits a HIGH-FEE (500 gwei) 3-hop router
        //    across pools (1, 2, 3), or a 2-pool swap across quiet pools (2, 3) that happen to
        //    have zero single-opinion swaps in this slot, colliding in a cycle with a 1-gwei
        //    arbitrage bot on (1, 2) and a 50-gwei swap on (1, 3), while pool 1 also has a
        //    single-opinion user swap `x` (score 0, fee 100).
        let router_batch = [
            make_tx(1, 0, 10, None, 100, decl(&[(1, 0)])), // single-opinion user on pool 1
            make_tx(2, 1, 20, None, 1, decl(&[(1, 100), (2, 0)])), // 1-gwei arb bot (lowest fee!)
            make_tx(3, 2, 21, None, 50, decl(&[(1, 0), (3, 100)])), // 50-gwei swap
            make_tx(4, 3, 22, None, 500, decl(&[(2, 100), (3, 0)])), // 500-gwei swap across quiet pools (2, 3)!
        ];
        let router_dag = resolve(&reg, &router_batch, &asym_cfg)?;
        router_dag.check_invariants()?;

        // The 1-gwei bot (tx 2) is demoted — NEVER the 500-gwei legitimate user (tx 4)!
        let r_tx4 = router_dag
            .receipts
            .iter()
            .find(|r| r.tx_id == TxId::from_u64(4));
        let r_tx2 = router_dag
            .receipts
            .iter()
            .find(|r| r.tx_id == TxId::from_u64(2));
        assert_eq!(r_tx4.map(|r| r.demotion_count), Some(0));
        assert_eq!(r_tx2.map(|r| r.demotion_count), Some(1));

        // 2. Benign 3-hop high-fee router (touching all 3 apps, fee 500) vs 2-app low-fee bots:
        let three_hop_batch = [
            make_tx(10, 0, 1, None, 500, decl(&[(1, 100), (2, 50), (3, 0)])), // 3-hop router, fee 500
            make_tx(11, 1, 2, None, 40, decl(&[(2, 100), (3, 50)])), // 2-hop, fee 40 (10 -> 11? No: on 2, 50<100; on 3, 0<50 => 11 -> 10!)
            make_tx(12, 2, 3, None, 1, decl(&[(1, 0), (2, 200)])), // 2-hop, fee 1: 12 vs 10 disagree, 12 -> 11 on 2 (200>100); add 10 -> 12 via 1-only
        ];
        let base_benign = resolve(&reg, &three_hop_batch, &EngineConfig::default())?;
        let asym_benign = resolve(&reg, &three_hop_batch, &asym_cfg)?;
        assert_eq!(asym_benign.execution_order, base_benign.execution_order);

        // 3. Cycle survivor's OWN legitimate unanimity link `y -> x` is preserved!
        //    Suppose `y` (M score 50 > x's M score 0!) legitimately out-scores `x` on M,
        //    even while `c` (fee 0) is demoted from `{c, y, h}`: `y` MUST still beat `x`!
        let legitimate_survivor = [
            make_tx(1, 0, 10, None, 100, decl(&[(1, 0)])), // x: M score 0, fee 100
            make_tx(2, 1, 20, None, 0, decl(&[(1, 100), (2, 0)])), // c: M score 100, Z1 score 0, fee 0
            make_tx(3, 2, 21, None, 2, decl(&[(1, 50), (3, 100)])), // y: M score 50 (> x!), Z2 score 100, fee 2
            make_tx(4, 3, 22, None, 2, decl(&[(2, 100), (3, 0)])), // h: Z1 score 100, Z2 score 0, fee 2
        ];
        let leg_dag = resolve(&reg, &legitimate_survivor, &asym_cfg)?;
        leg_dag.check_invariants()?;
        let pos = |id: u64| {
            leg_dag
                .execution_order
                .iter()
                .position(|t| t == &TxId::from_u64(id))
        };
        assert!(pos(3) < pos(1)); // y's direct unanimity over x on M is preserved!
        Ok(())
    }

    #[test]
    fn deferred_wildcard_and_wildcard_nonce_successor_follow_mip605() -> ApesResult<()> {
        let reg = linear_registry(&[1])?;
        let txs = [
            make_tx(1, 0, 1, Some(0), 10_000, InteractionDeclaration::Wildcard),
            make_tx(2, 1, 1, Some(1), 10_000, decl(&[(1, 1_000_000)])),
            make_tx(3, 2, 2, Some(0), 1, decl(&[(1, 10)])),
            make_tx(4, 3, 3, Some(0), 5, InteractionDeclaration::Wildcard),
        ];
        let dag = resolve(&reg, &txs, &EngineConfig::default())?;
        dag.check_invariants()?;
        assert_eq!(
            dag.execution_order,
            vec![
                TxId::from_u64(3),
                TxId::from_u64(1),
                TxId::from_u64(2),
                TxId::from_u64(4),
            ]
        );
        Ok(())
    }

    #[test]
    fn single_opinion_nonce_cycle_uses_mip605_second_preference() -> ApesResult<()> {
        let reg = linear_registry(&[1, 2])?;
        let txs = [
            make_tx(1, 0, 1, Some(0), 100, decl(&[(1, 0)])),
            make_tx(2, 1, 1, Some(1), 50, decl(&[(2, 100)])),
            make_tx(3, 2, 2, Some(0), 100, decl(&[(2, 0)])),
            make_tx(4, 3, 2, Some(1), 10, decl(&[(1, 100)])),
        ];
        let dag = resolve(&reg, &txs, &EngineConfig::default())?;
        dag.check_invariants()?;
        assert_eq!(dag.sccs_detected, 1);
        assert_eq!(dag.demotions_applied, 1);

        let (oracle_order, oracle_receipts) = bruteforce_mip605_oracle(
            &reg,
            &txs,
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
        )?;
        assert_eq!(dag.execution_order, oracle_order);
        let got_receipts: Vec<_> = dag
            .receipts
            .iter()
            .map(|r| (r.reason, r.demotion_count))
            .collect();
        assert_eq!(got_receipts, oracle_receipts);
        Ok(())
    }

    #[test]
    fn single_opinion_trapped_inside_multi_app_cycle_preserves_external_links() -> ApesResult<()> {
        let reg = linear_registry(&[1, 2, 3])?;
        let txs = [
            make_tx(1, 0, 1, None, 0, decl(&[(1, 100), (2, 0)])),
            make_tx(2, 1, 2, None, 40, decl(&[(2, 100), (3, 0)])),
            make_tx(3, 2, 3, None, 30, decl(&[(1, 10), (3, 100)])),
            make_tx(10, 3, 10, None, 5, decl(&[(1, 50)])),
            make_tx(11, 4, 11, None, 500, decl(&[(1, 0)])),
        ];
        let dag = resolve(&reg, &txs, &EngineConfig::default())?;
        dag.check_invariants()?;

        let (oracle_order, oracle_receipts) = bruteforce_mip605_oracle(
            &reg,
            &txs,
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
        )?;
        assert_eq!(dag.execution_order, oracle_order);
        let got_receipts: Vec<_> = dag
            .receipts
            .iter()
            .map(|r| (r.reason, r.demotion_count))
            .collect();
        assert_eq!(got_receipts, oracle_receipts);
        Ok(())
    }

    #[test]
    fn guardrails_abort_demoted_or_stale_txs_and_compact_ranks() -> ApesResult<()> {
        let reg = linear_registry(&[1, 2, 3])?;
        let mut t1 = make_tx(1, 0, 1, None, 50, decl(&[(1, 0), (2, 100)]));
        let mut t2 = make_tx(2, 1, 2, None, 40, decl(&[(2, 0), (3, 100)]));
        let mut t3 = make_tx(3, 2, 3, None, 1, decl(&[(3, 0), (1, 100)]));
        let mut t4 = make_tx(4, 3, 4, None, 0, InteractionDeclaration::Wildcard);

        t3.guardrail.abort_on_demotion = true;
        t4.guardrail.worst_allowed_rank = Some(1);
        t1.guardrail.max_demotions = Some(0);
        t2.guardrail.worst_allowed_rank = Some(1);

        let cfg = EngineConfig {
            enable_guardrails: true,
            partition_lanes: true,
            ..EngineConfig::default()
        };
        let dag = resolve(&reg, &[t1, t2, t3, t4], &cfg)?;
        dag.check_invariants()?;
        assert_eq!(
            dag.execution_order,
            vec![TxId::from_u64(1), TxId::from_u64(2)]
        );
        assert_eq!(
            dag.aborted,
            vec![
                AbortedTx {
                    tx_id: TxId::from_u64(3),
                    reason: AbortReason::AbortedOnCycleDemotion { demotion_count: 1 },
                },
                AbortedTx {
                    tx_id: TxId::from_u64(4),
                    reason: AbortReason::ExceededWorstAllowedRank {
                        actual_rank: 2,
                        worst_allowed_rank: 1,
                    },
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn randomized_condensed_solver_matches_bruteforce_mip605_oracle_and_permutations()
    -> ApesResult<()> {
        let mut rng_state = 0xCAFE_BABE_1337_BEEFu64;
        let mut next_u64 = || {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            rng_state
        };

        let reg = linear_registry(&[0, 1, 2, 3])?;

        for case in 0..500 {
            let n = ((next_u64() % 16) + 1) as usize;
            let num_senders = (next_u64() % 8) + 1;
            let mut sender_nonce = vec![0u64; num_senders as usize];
            let mut txs = Vec::with_capacity(n);

            for i in 0..n {
                let id = (i as u64) + 1;
                let idx = u32::try_from(i).unwrap_or(0);
                let sender = (next_u64() % num_senders) + 1;
                let use_nonce = next_u64() % 3 == 0;
                let nonce = if use_nonce {
                    let slot = &mut sender_nonce[(sender - 1) as usize];
                    // Periodically inject intra-batch nonce jumps (+2 or +3) to stress Cadence gaps!
                    let step = if next_u64() % 4 == 0 { 2 } else { 1 };
                    let cur = *slot;
                    *slot += step;
                    Some(cur)
                } else {
                    None
                };
                let fee = u128::from(next_u64() % 6);

                let kind = next_u64() % 11;
                let interactions = if kind == 0 {
                    InteractionDeclaration::Wildcard
                } else if kind == 1 {
                    InteractionDeclaration::Declared(Vec::new())
                } else if kind == 2 {
                    // Single registered app + unregistered app 99 to stress bucket boundary gate!
                    decl(&[(next_u64() % 4, next_u64() % 4), (99, next_u64() % 4)])
                } else if kind <= 6 {
                    let a = next_u64() % 4;
                    let v = next_u64() % 4;
                    decl(&[(a, v)])
                } else {
                    let deg = if next_u64() % 3 == 0 { 3 } else { 2 };
                    let mut chosen_apps = BTreeSet::new();
                    while chosen_apps.len() < deg {
                        chosen_apps.insert(next_u64() % 4);
                    }
                    let pairs: Vec<(u64, u64)> = chosen_apps
                        .into_iter()
                        .map(|a| (a, next_u64() % 4))
                        .collect();
                    decl(&pairs)
                };

                txs.push(make_tx(id, idx, sender, nonce, fee, interactions));
            }

            let base_dag = resolve(
                &reg,
                &txs,
                &EngineConfig {
                    cycle_policy: CycleResolutionPolicy::BaselinePriorityFeeDemotion,
                    partition_lanes: true,
                    ..EngineConfig::default()
                },
            )?;
            base_dag.check_invariants()?;

            let asym_dag = resolve(
                &reg,
                &txs,
                &EngineConfig {
                    cycle_policy: CycleResolutionPolicy::AsymmetricCycleBlame,
                    partition_lanes: true,
                    ..EngineConfig::default()
                },
            )?;
            asym_dag.check_invariants()?;

            // Order preservation check: whenever no cycles occur (`demotions_applied == 0`),
            // `AsymmetricCycleBlame` MUST produce the exact same order & receipts as Baseline!
            if base_dag.demotions_applied == 0 {
                assert_eq!(asym_dag.execution_order, base_dag.execution_order);
                assert_eq!(asym_dag.receipts, base_dag.receipts);
            }

            for (policy, dag) in [
                (
                    CycleResolutionPolicy::BaselinePriorityFeeDemotion,
                    &base_dag,
                ),
                (CycleResolutionPolicy::AsymmetricCycleBlame, &asym_dag),
            ] {
                let by_id: BTreeMap<&TxId, &SequencedTx> =
                    txs.iter().map(|t| (&t.tx_id, t)).collect();
                for wave in &dag.waves {
                    if wave.len() > 1 {
                        let mut senders = BTreeSet::new();
                        let mut apps = BTreeSet::new();
                        for id in wave {
                            let Some(&tx) = by_id.get(id) else {
                                return Err(ApesError::DagInvariant("missing tx".into()));
                            };
                            assert!(!tx.is_wildcard(), "wildcard must run in an isolated wave");
                            assert!(senders.insert(&tx.sender), "wave sender conflict");
                            for entry in tx.interactions.entries() {
                                assert!(apps.insert(&entry.app_id), "wave app conflict");
                            }
                        }
                    }
                }

                let (expected_order, expected_receipts) =
                    bruteforce_mip605_oracle(&reg, &txs, policy)?;
                assert_eq!(
                    dag.execution_order, expected_order,
                    "order mismatch on case {case}, policy {policy:?}"
                );
                let got_receipts: Vec<_> = dag
                    .receipts
                    .iter()
                    .map(|r| (r.reason, r.demotion_count))
                    .collect();
                assert_eq!(
                    got_receipts, expected_receipts,
                    "receipt mismatch on case {case}, policy {policy:?}"
                );

                if case % 25 == 0 {
                    let mut shuffled = txs.clone();
                    for k in (1..shuffled.len()).rev() {
                        let swap_with = (next_u64() as usize) % (k + 1);
                        shuffled.swap(k, swap_with);
                    }
                    let dag_shuf = resolve(
                        &reg,
                        &shuffled,
                        &EngineConfig {
                            cycle_policy: policy,
                            partition_lanes: true,
                            ..EngineConfig::default()
                        },
                    )?;
                    dag_shuf.check_invariants()?;
                    assert_eq!(dag_shuf.execution_order, dag.execution_order);
                    assert_eq!(dag_shuf.receipts, dag.receipts);
                    assert_eq!(dag_shuf.nonce_gaps, dag.nonce_gaps);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn bam_primitives_provenance_status_byte_rank_slippage_and_fee_floor() -> ApesResult<()> {
        use crate::config::MultiOpinionFeeFloor;

        let reg = linear_registry(&[1, 2, 3, 4])?;

        // 1. All 5 `SequencingProvenance` variants + 1-byte `status_byte` decoding:
        //    - tx 9: high-score single on app 1 (`Unanimous`)
        //    - tx 10, 11, 12: 3-app unanimity cycle on apps 1, 2, 3 (`tx 12` has lowest fee => `CycleDemoted`)
        //    - tx 20: isolated tx on app 4 (`FeeTieBreak`)
        //    - tx 30 (sender 9, nonce 0): `Wildcard`
        //    - tx 31 (sender 9, nonce 1): declaring successor of `tx 30` => `WildcardDeferred`
        let batch_with_unanim = [
            make_tx(9, 0, 8, None, 1, decl(&[(1, 500)])),
            make_tx(10, 1, 1, None, 50, decl(&[(1, 100), (2, 0)])),
            make_tx(11, 2, 2, None, 40, decl(&[(2, 100), (3, 0)])),
            make_tx(12, 3, 3, None, 5, decl(&[(3, 100), (1, 0)])),
            make_tx(20, 4, 4, None, 20, decl(&[(4, 10)])),
            make_tx(30, 5, 9, Some(0), 99, InteractionDeclaration::Wildcard),
            make_tx(31, 6, 9, Some(1), 99, decl(&[(4, 999)])),
        ];
        let dag_u = resolve(&reg, &batch_with_unanim, &EngineConfig::default())?;
        dag_u.check_invariants()?;

        let mut tags = BTreeSet::new();
        for r in &dag_u.receipts {
            let dec = DecodedReceiptStatusByte::decode(r.status_byte);
            assert_eq!(dec.provenance_tag, r.provenance.tag_3bit());
            tags.insert(dec.provenance_tag);
        }
        assert_eq!(tags, BTreeSet::from([0u8, 1, 2, 3, 4]));

        // 2. Sub-slot rank-slippage TTL (`max_rank_slippage`) aborts displaced Figure-6 victim,
        //    AND `MultiOpinionFeeFloor` blocks cheap 0-fee multi-opinion Figure-6 cycle injection:
        let mut victim_x = make_tx(1, 0, 1, None, 100, decl(&[(1, 0)]));
        victim_x.guardrail.max_rank_slippage = Some(1);
        let c = make_tx(2, 1, 2, None, 0, decl(&[(1, 100), (2, 0)]));
        let y = make_tx(3, 2, 2, None, 2, decl(&[(1, 0), (3, 100)]));
        let h = make_tx(4, 3, 2, None, 2, decl(&[(2, 100), (3, 0)]));
        let fig6 = [victim_x, c, y, h];

        let ttl_dag = resolve(
            &reg,
            &fig6,
            &EngineConfig {
                enable_guardrails: true,
                ..EngineConfig::default()
            },
        )?;
        ttl_dag.check_invariants()?;
        assert_eq!(ttl_dag.aborted.len(), 1);
        assert!(matches!(
            ttl_dag.aborted[0].reason,
            AbortReason::ExceededMaxRankSlippage {
                default_rank: 0,
                actual_rank: 3,
                max_slippage: 1,
            }
        ));

        // With `MultiOpinionFeeFloor` (`score_cap = 0, min_priority_fee = 35`), cheap multi-opinion
        // `{c, y, h}` have scores clamped to `0` so NO cycle forms and `victim_x` executes at rank 0!
        let floor_dag = resolve(
            &reg,
            &fig6,
            &EngineConfig {
                enable_guardrails: true,
                multi_opinion_fee_floor: Some(MultiOpinionFeeFloor {
                    score_cap: Score(0),
                    min_priority_fee: PriorityFee(35),
                }),
                ..EngineConfig::default()
            },
        )?;
        floor_dag.check_invariants()?;
        assert_eq!(floor_dag.sccs_detected, 0);
        assert!(floor_dag.aborted.is_empty());
        assert_eq!(floor_dag.execution_order[0], TxId::from_u64(1));
        Ok(())
    }

    #[test]
    fn mega_scc_batch_demotion_and_bounded_fallback_preserve_invariants_and_nonces()
    -> ApesResult<()> {
        let reg = linear_registry(&[1, 2, 3, 4])?;

        // Build a synthetic mega-SCC chaining 12 overlapping 3-cycles across apps 1, 2, 3
        // plus trapped single-opinion bucket txs and a same-sender nonced pair!
        let mut txs = Vec::new();
        let mut next_id = 1u64;
        let mut idx = 0u32;
        for k in 0..12u64 {
            let hi = 1_000 - k * 10;
            let lo = 10 + k;
            txs.push(make_tx(
                next_id,
                idx,
                100 + k,
                if k == 0 { Some(0) } else { None },
                u128::from(k),
                decl(&[(1, hi), (2, lo)]),
            ));
            next_id += 1;
            idx += 1;
            txs.push(make_tx(
                next_id,
                idx,
                100 + k,
                if k == 0 { Some(1) } else { None },
                u128::from(20 + k),
                decl(&[(2, hi), (3, lo)]),
            ));
            next_id += 1;
            idx += 1;
            txs.push(make_tx(
                next_id,
                idx,
                300 + k,
                None,
                u128::from(40 + k),
                decl(&[(3, hi), (1, lo)]),
            ));
            next_id += 1;
            idx += 1;
        }
        // Trapped single-opinion bucket txs on app 1 (scores 200, 500, 800) + external tx on app 4:
        for s in [200u64, 500, 800] {
            txs.push(make_tx(next_id, idx, 900 + s, None, 300, decl(&[(1, s)])));
            next_id += 1;
            idx += 1;
        }
        txs.push(make_tx(next_id, idx, 999, None, 5, decl(&[(4, 50)])));

        let seq_dag = resolve(&reg, &txs, &EngineConfig::default())?;
        seq_dag.check_invariants()?;
        assert_eq!(seq_dag.sccs_detected, 1);
        assert!(seq_dag.demotions_applied >= 10);

        for policy in [
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
            CycleResolutionPolicy::AsymmetricCycleBlame,
        ] {
            // 1. Batch demotion (`demotion_batch_size = 8`) drastically reduces Tarjan rescans
            //    while upholding all DAG, wave/lane, receipt, and permutation invariants:
            let batch_cfg = EngineConfig {
                cycle_policy: policy,
                demotion_batch_size: 8,
                partition_lanes: true,
                ..EngineConfig::default()
            };
            let batch_dag = resolve(&reg, &txs, &batch_cfg)?;
            batch_dag.check_invariants()?;
            assert!(batch_dag.demotions_applied < seq_dag.demotions_applied);
            assert_eq!(batch_dag.sccs_fallback_collapsed, 0);

            let mut rev = txs.clone();
            rev.reverse();
            let batch_rev = resolve(&reg, &rev, &batch_cfg)?;
            batch_rev.check_invariants()?;
            assert_eq!(batch_rev.execution_order, batch_dag.execution_order);
            assert_eq!(batch_rev.receipts, batch_dag.receipts);

            // 2. Hard per-block demotion cap (`max_demotions_per_block = Some(3)`) cleanly
            //    collapses residual cycles to Default Order in `<= 3` iterations while keeping
            //    mandatory nonces (`tx 1 -> tx 2`) and single-opinion bucket order (`800 -> 500 -> 200`)!
            let cap_cfg = EngineConfig {
                cycle_policy: policy,
                max_demotions_per_block: Some(3),
                partition_lanes: true,
                ..EngineConfig::default()
            };
            let cap_dag = resolve(&reg, &txs, &cap_cfg)?;
            cap_dag.check_invariants()?;
            assert_eq!(cap_dag.demotions_applied, 3);
            assert!(cap_dag.sccs_fallback_collapsed >= 1);

            let cap_rev = resolve(&reg, &rev, &cap_cfg)?;
            cap_rev.check_invariants()?;
            assert_eq!(cap_rev.execution_order, cap_dag.execution_order);
            assert_eq!(cap_rev.receipts, cap_dag.receipts);
        }

        // 3. Isolated Figure-6 3-tx cycle is 100% unchanged when `demotion_batch_size = 64`:
        let fig6 = [
            make_tx(1, 0, 1, None, 100, decl(&[(1, 0)])),
            make_tx(2, 1, 2, None, 0, decl(&[(1, 100), (2, 0)])),
            make_tx(3, 2, 2, None, 2, decl(&[(1, 0), (3, 100)])),
            make_tx(4, 3, 2, None, 2, decl(&[(2, 100), (3, 0)])),
        ];
        let fig6_seq = resolve(&reg, &fig6, &EngineConfig::default())?;
        let fig6_bat = resolve(
            &reg,
            &fig6,
            &EngineConfig {
                demotion_batch_size: 64,
                ..EngineConfig::default()
            },
        )?;
        assert_eq!(fig6_seq.execution_order, fig6_bat.execution_order);
        assert_eq!(fig6_seq.receipts, fig6_bat.receipts);
        Ok(())
    }
}
