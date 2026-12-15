//! Shared deterministic workload generators and p50/p99/p99.9 latency + demotion
//! telemetry harness for APES benchmarks.

use std::time::Instant;

use apes_core::{
    ApesResult, AppId, AppInteraction, AppPreferences, CycleResolutionPolicy, DeclaredMethod,
    DemotionGuardrail, EngineConfig, InteractionDeclaration, MethodId, MethodMatcher,
    PreferenceRegistry, PriorityFee, ScoringClause, SenderId, SequencedTx, TxId, resolve,
};

/// Small deterministic xorshift PRNG; benchmarks never use OS randomness.
#[derive(Clone, Debug)]
pub struct XorShift64(u64);

impl XorShift64 {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Builds `apps` linear-scoring apps and `n` transactions, each declaring one or two of them.
pub fn synthetic_batch(
    n: u32,
    apps: u64,
    seed: u64,
) -> ApesResult<(PreferenceRegistry, Vec<SequencedTx>)> {
    let apps = apps.max(1);
    let mut registry = PreferenceRegistry::new();
    for a in 0..apps {
        registry.register(AppPreferences::new(
            AppId::from_u64(a),
            u64::from(u32::MAX),
            vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
        ))?;
    }

    let mut rng = XorShift64::new(seed);
    let txs = (0..n)
        .map(|i| {
            let first = rng.next_u64() % apps;
            let mut entries = vec![AppInteraction {
                app_id: AppId::from_u64(first),
                methods: vec![DeclaredMethod::new(
                    MethodId::from_u32(1),
                    rng.next_u64() % u64::from(u32::MAX),
                )],
            }];
            let second = rng.next_u64() % apps;
            if second != first && rng.next_u64() % 4 == 0 {
                entries.push(AppInteraction {
                    app_id: AppId::from_u64(second),
                    methods: vec![DeclaredMethod::new(
                        MethodId::from_u32(1),
                        rng.next_u64() % 1_000,
                    )],
                });
            }
            SequencedTx {
                tx_id: TxId::from_u64(rng.next_u64()),
                tx_index: i,
                sender: SenderId::from_u64(rng.next_u64()),
                nonce: None,
                priority_fee: PriorityFee(u128::from(rng.next_u64() % 1_000)),
                interactions: InteractionDeclaration::Declared(entries),
                guardrail: DemotionGuardrail::default(),
            }
        })
        .collect();
    Ok((registry, txs))
}

/// Cyclic stress profile for solver benchmarking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CyclicProfile {
    /// 0% preference cycles: single-opinion traffic, aligned 2-market routes, and wildcards.
    Acyclic,
    /// `pct`% of transactions form 3-tx MIP 605 Figure 6 (`M` / `Z1`–`Z2`) helper-bridge cycles
    /// competing directly against single-opinion swaps on contested markets.
    Figure6Bridges { pct: u32 },
    /// `pct`% of transactions form overlapping 5-tx multi-hop helper bridges
    /// (`M` / `Z1 -> Z2 -> Z3 -> Z4`) plus 3-market cross-DEX contention cycles (`A -> B -> C -> A`),
    /// forcing multi-step nested Tarjan SCC rescans and iterative demotions.
    DenseMultiHop { pct: u32 },
    /// Pathological worst-case cascade: `pct`% 3-tx helper cycles span from `u32::MAX - 1`
    /// down to `100`, trapping intermediate single-opinion swaps (`101..1_000_000`) and
    /// cross-market 2-app routes into a single block-wide mega-SCC (exercising cyclic
    /// bucket shattering + hundreds of mega-SCC demotions).
    GlobalCascade { pct: u32 },
}

fn decl_pairs(entries: &[(AppId, u64)]) -> InteractionDeclaration {
    InteractionDeclaration::Declared(
        entries
            .iter()
            .map(|(app_id, param)| AppInteraction {
                app_id: app_id.clone(),
                methods: vec![DeclaredMethod::new(MethodId::from_u32(1), *param)],
            })
            .collect(),
    )
}

/// Builds a deterministic block of `n` transactions across `markets` opinionated markets
/// according to `profile`.
pub fn build_cyclic_workload(
    n: u32,
    markets: u64,
    profile: CyclicProfile,
    seed: u64,
) -> ApesResult<(PreferenceRegistry, Vec<SequencedTx>)> {
    let markets = markets.max(4);
    let mut registry = PreferenceRegistry::new();
    for a in 0..markets {
        registry.register(AppPreferences::new(
            AppId::from_u64(a),
            u64::from(u32::MAX),
            vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
        ))?;
    }

    let helper_base: u64 = 1_000_000;
    let mut rng = XorShift64::new(seed);
    let mut txs = Vec::with_capacity(n as usize);
    let mut next_id: u64 = 1;
    let mut tx_idx: u32 = 0;

    match profile {
        CyclicProfile::Acyclic => {}
        CyclicProfile::Figure6Bridges { pct } => {
            let target_txs = ((u64::from(n) * u64::from(pct.min(90))) / 100) as u32;
            let num_cycles = target_txs / 3;
            for c in 0..num_cycles {
                let z1_id = helper_base + u64::from(c) * 2;
                let z2_id = z1_id + 1;
                for hid in [z1_id, z2_id] {
                    registry.register(AppPreferences::new(
                        AppId::from_u64(hid),
                        1_000,
                        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
                    ))?;
                }
                let m = AppId::from_u64(rng.next_u64() % markets);
                let z1 = AppId::from_u64(z1_id);
                let z2 = AppId::from_u64(z2_id);
                // Place `c` (cancel tier 2_000_000) and `y` (order tier 1_500_000) above lower
                // retail swaps (`0..1_000_000`) without trapping oracle updates (`3_000_000`) inside.
                for (pairs, fee) in [
                    (vec![(m.clone(), 2_000_000), (z1.clone(), 0)], 0u128),
                    (vec![(m, 1_500_000), (z2.clone(), 100)], 2u128),
                    (vec![(z1, 100), (z2, 0)], 2u128),
                ] {
                    txs.push(SequencedTx {
                        tx_id: TxId::from_u64(next_id),
                        tx_index: tx_idx,
                        sender: SenderId::from_u64(next_id),
                        nonce: None,
                        priority_fee: PriorityFee(fee),
                        interactions: decl_pairs(&pairs),
                        guardrail: DemotionGuardrail::default(),
                    });
                    next_id += 1;
                    tx_idx += 1;
                }
            }
        }
        CyclicProfile::DenseMultiHop { pct } => {
            let target_txs = ((u64::from(n) * u64::from(pct.min(90))) / 100) as u32;
            // Half 5-tx 4-helper multi-hop bridge cycles (`M / Z1..Z4`), half overlapping
            // 6-tx coupled double-cycles across triples of markets `(A, B, C)` requiring
            // multiple iterative demotion rounds per SCC!
            let half = target_txs / 2;
            let num_multihop = half / 5;
            let num_coupled = (target_txs - num_multihop * 5) / 6;

            for c in 0..num_multihop {
                let base_z = helper_base + u64::from(c) * 4;
                for off in 0..4 {
                    registry.register(AppPreferences::new(
                        AppId::from_u64(base_z + off),
                        1_000,
                        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
                    ))?;
                }
                let m = AppId::from_u64(rng.next_u64() % markets);
                let z1 = AppId::from_u64(base_z);
                let z2 = AppId::from_u64(base_z + 1);
                let z3 = AppId::from_u64(base_z + 2);
                let z4 = AppId::from_u64(base_z + 3);
                // 5-cycle: c -> y (on M), y -> h1 (on Z4), h1 -> h2 (on Z3), h2 -> h3 (on Z2), h3 -> c (on Z1)
                for (pairs, fee) in [
                    (vec![(m.clone(), 2_000_000), (z1.clone(), 0)], 0u128),
                    (vec![(m, 1_500_000), (z4.clone(), 100)], 3u128),
                    (vec![(z4, 0), (z3.clone(), 100)], 4u128),
                    (vec![(z3, 0), (z2.clone(), 100)], 5u128),
                    (vec![(z2, 0), (z1, 100)], 6u128),
                ] {
                    txs.push(SequencedTx {
                        tx_id: TxId::from_u64(next_id),
                        tx_index: tx_idx,
                        sender: SenderId::from_u64(next_id),
                        nonce: None,
                        priority_fee: PriorityFee(fee),
                        interactions: decl_pairs(&pairs),
                        guardrail: DemotionGuardrail::default(),
                    });
                    next_id += 1;
                    tx_idx += 1;
                }
            }

            // Coupled 6-tx cluster on isolated cluster helper triples `(C0, C1, C2)` so each
            // cluster forms a 6-vertex SCC needing >= 2 sequential Tarjan + demotion passes!
            let cluster_base: u64 = 5_000_000;
            for k in 0..num_coupled {
                let c0_id = cluster_base + u64::from(k) * 3;
                for off in 0..3 {
                    registry.register(AppPreferences::new(
                        AppId::from_u64(c0_id + off),
                        1_000,
                        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
                    ))?;
                }
                let a = AppId::from_u64(c0_id);
                let b = AppId::from_u64(c0_id + 1);
                let c = AppId::from_u64(c0_id + 2);
                // Two intertwined 3-cycles on (a, b, c) -> 6-node SCC requiring 2 demotion rounds!
                for (pairs, fee) in [
                    (vec![(a.clone(), 200), (b.clone(), 10)], 50u128),
                    (vec![(b.clone(), 200), (c.clone(), 10)], 40u128),
                    (vec![(c.clone(), 200), (a.clone(), 10)], 1u128),
                    (vec![(a.clone(), 150), (b.clone(), 5)], 45u128),
                    (vec![(b, 150), (c.clone(), 5)], 35u128),
                    (vec![(c, 150), (a, 5)], 2u128),
                ] {
                    txs.push(SequencedTx {
                        tx_id: TxId::from_u64(next_id),
                        tx_index: tx_idx,
                        sender: SenderId::from_u64(next_id),
                        nonce: None,
                        priority_fee: PriorityFee(fee),
                        interactions: decl_pairs(&pairs),
                        guardrail: DemotionGuardrail::default(),
                    });
                    next_id += 1;
                    tx_idx += 1;
                }
            }
        }
        CyclicProfile::GlobalCascade { pct } => {
            let target_txs = ((u64::from(n) * u64::from(pct.min(90))) / 100) as u32;
            let num_cycles = target_txs / 3;
            let top_score = u64::from(u32::MAX) - 1;
            for c in 0..num_cycles {
                let z1_id = helper_base + u64::from(c) * 2;
                let z2_id = z1_id + 1;
                for hid in [z1_id, z2_id] {
                    registry.register(AppPreferences::new(
                        AppId::from_u64(hid),
                        1_000,
                        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
                    ))?;
                }
                let m = AppId::from_u64(rng.next_u64() % markets);
                let z1 = AppId::from_u64(z1_id);
                let z2 = AppId::from_u64(z2_id);
                for (pairs, fee) in [
                    (vec![(m.clone(), top_score), (z1.clone(), 0)], 0u128),
                    (vec![(m, 100), (z2.clone(), 100)], 2u128),
                    (vec![(z1, 100), (z2, 0)], 2u128),
                ] {
                    txs.push(SequencedTx {
                        tx_id: TxId::from_u64(next_id),
                        tx_index: tx_idx,
                        sender: SenderId::from_u64(next_id),
                        nonce: None,
                        priority_fee: PriorityFee(fee),
                        interactions: decl_pairs(&pairs),
                        guardrail: DemotionGuardrail::default(),
                    });
                    next_id += 1;
                    tx_idx += 1;
                }
            }
        }
    }

    // Fill remaining transactions with single-opinion traffic, aligned 2-app routes, and wildcards.
    while tx_idx < n {
        let roll = rng.next_u64() % 100;
        let interactions = if roll < 3 {
            InteractionDeclaration::Wildcard
        } else if roll < 8 {
            let a1 = rng.next_u64() % markets;
            let a2 = (a1 + 1 + (rng.next_u64() % (markets - 1))) % markets;
            let urgency = rng.next_u64() % 100_000;
            decl_pairs(&[
                (AppId::from_u64(a1), urgency),
                (AppId::from_u64(a2), urgency),
            ])
        } else if roll < 13 {
            // High-score oracle update (`3_000_000`).
            let a = rng.next_u64() % markets;
            decl_pairs(&[(AppId::from_u64(a), 3_000_000)])
        } else {
            let a = rng.next_u64() % markets;
            let param = rng.next_u64() % 1_000_000;
            decl_pairs(&[(AppId::from_u64(a), param)])
        };

        txs.push(SequencedTx {
            tx_id: TxId::from_u64(next_id),
            tx_index: tx_idx,
            sender: SenderId::from_u64(rng.next_u64()),
            nonce: None,
            priority_fee: PriorityFee(u128::from(rng.next_u64() % 1_000)),
            interactions,
            guardrail: DemotionGuardrail::default(),
        });
        next_id += 1;
        tx_idx += 1;
    }

    Ok((registry, txs))
}

/// Measured latency percentiles and demotion telemetry for one workload configuration.
#[derive(Clone, Debug)]
pub struct LatencySummary {
    pub label: String,
    pub block_size: u32,
    pub policy: CycleResolutionPolicy,
    pub samples: usize,
    pub sccs_detected: usize,
    pub demotions_applied: usize,
    pub sccs_fallback_collapsed: usize,
    pub p50_us: u64,
    pub p99_us: u64,
    pub p999_us: u64,
    pub max_us: u64,
}

/// Runs `samples` timed iterations (after 2 warmup iterations) and computes exact
/// `p50`, `p99`, `p99.9`, `max` latencies (in microseconds) alongside `sccs_detected`
/// and `demotions_applied`.
pub fn measure_latency_percentiles(
    label: impl Into<String>,
    block_size: u32,
    profile: CyclicProfile,
    policy: CycleResolutionPolicy,
    samples: usize,
) -> ApesResult<LatencySummary> {
    let cfg = EngineConfig {
        cycle_policy: policy,
        ..EngineConfig::default()
    };
    measure_latency_percentiles_with_config(label, block_size, profile, &cfg, samples)
}

/// Runs `samples` timed iterations (after 2 warmup iterations) under an explicit `EngineConfig`
/// (e.g., `demotion_batch_size` or `max_demotions_per_block` mega-SCC DoS mitigations).
pub fn measure_latency_percentiles_with_config(
    label: impl Into<String>,
    block_size: u32,
    profile: CyclicProfile,
    cfg: &EngineConfig,
    samples: usize,
) -> ApesResult<LatencySummary> {
    let samples = samples.max(1);
    let markets = (u64::from(block_size) / 125).max(16);
    let (registry, txs) = build_cyclic_workload(block_size, markets, profile, 0x5eed)?;

    let mut sccs_detected = 0usize;
    let mut demotions_applied = 0usize;
    let mut sccs_fallback_collapsed = 0usize;
    for _ in 0..2 {
        let dag = resolve(&registry, &txs, cfg)?;
        sccs_detected = dag.sccs_detected;
        demotions_applied = dag.demotions_applied;
        sccs_fallback_collapsed = dag.sccs_fallback_collapsed;
    }

    let mut durations_us = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        let dag = resolve(&registry, &txs, cfg)?;
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        sccs_detected = dag.sccs_detected;
        demotions_applied = dag.demotions_applied;
        sccs_fallback_collapsed = dag.sccs_fallback_collapsed;
        durations_us.push(elapsed_us);
    }
    durations_us.sort_unstable();

    let pick = |num: usize, den: usize| -> u64 {
        let idx = ((samples - 1) * num) / den;
        durations_us[idx]
    };

    Ok(LatencySummary {
        label: label.into(),
        block_size,
        policy: cfg.cycle_policy,
        samples,
        sccs_detected,
        demotions_applied,
        sccs_fallback_collapsed,
        p50_us: pick(500, 1_000),
        p99_us: pick(990, 1_000),
        p999_us: pick(999, 1_000),
        max_us: durations_us[samples - 1],
    })
}
