//! Targeted adversarial and property-based hardening audit tests for `apes-core`:
//! 1. Cadence multi-proposer nonce gaps, stale nonces (`< base_nonce`), `u64::MAX` bounds,
//!    and contiguous executed account-nonce sequence invariants.
//! 2. Twin-bucket condensation gates (`ScopeFilter`, unmatched clauses, multi-declared apps,
//!    double-aborted guardrail star-bridge hubs).
//! 3. `AsymmetricCycleBlame` fairness (zero router false positives, benign equivalence) and
//!    adversarial fuzzing against 1..=5-helper + sybil + multi-nonce disagreement trampolines.

use std::collections::{BTreeMap, BTreeSet};

use apes_core::{
    AbortReason, ApesResult, AppId, AppInteraction, AppPreferences, CycleResolutionPolicy,
    DeclaredMethod, DemotionGuardrail, EngineConfig, InteractionDeclaration, MethodId,
    MethodMatcher, NonceGapTx, OrderingReason, PreferenceRegistry, PriorityFee, ScopeFilter,
    ScoreAggregation, ScoringClause, SenderId, SequencedTx, StaleNonceTx, TxId, resolve,
    resolve_with_base_nonces,
};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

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

fn linear_registry(apps: &[u64]) -> ApesResult<PreferenceRegistry> {
    let mut reg = PreferenceRegistry::new();
    for &a in apps {
        reg.register(AppPreferences::new(
            app(a),
            10_000_000,
            vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
        ))?;
    }
    Ok(reg)
}

// ============================================================================
// 1. Cadence Multi-Proposer Nonce-Gap & Stale-Nonce Hardening Tests
// ============================================================================

#[test]
fn cadence_stale_proposer_nonces_do_not_poison_or_wildcard_taint_live_sequence() -> ApesResult<()> {
    let reg = linear_registry(&[1])?;
    // Sender 7 has on-chain `base_nonce = 5`.
    // - Lagging Proposer B included stale wildcard `nonce = 3` and stale swap `nonce = 4`.
    // - Up-to-date Proposer A included valid high-score oracle update `nonce = 5` (score 1_000,
    //   fee 1), valid `nonce = 6` (score 500, fee 1), and gap `nonce = 8` (`7` missing!).
    // - Sender 8 included competing single-opinion swap (score 50, high fee 500).
    let txs = [
        make_tx(1, 0, 7, Some(3), 999, InteractionDeclaration::Wildcard),
        make_tx(2, 1, 7, Some(4), 999, decl(&[(1, 2_000)])),
        make_tx(3, 2, 7, Some(5), 1, decl(&[(1, 1_000)])),
        make_tx(4, 3, 7, Some(6), 1, decl(&[(1, 500)])),
        make_tx(5, 4, 7, Some(8), 999, decl(&[(1, 5_000)])),
        make_tx(6, 5, 8, Some(0), 500, decl(&[(1, 50)])),
    ];

    let mut base_nonces = BTreeMap::new();
    base_nonces.insert(SenderId::from_u64(7), 5);
    base_nonces.insert(SenderId::from_u64(8), 0);

    let cfg = EngineConfig {
        abort_on_nonce_gap: true,
        partition_lanes: true,
        ..EngineConfig::default()
    };
    let dag = resolve_with_base_nonces(&reg, &txs, &cfg, &base_nonces)?;
    dag.check_invariants()?;

    // Exactly `nonce = 3, 4` are recorded as stale; ONLY `nonce = 8` is recorded as a gap.
    assert_eq!(
        dag.stale_nonces,
        vec![
            StaleNonceTx {
                tx_id: TxId::from_u64(1),
                sender: SenderId::from_u64(7),
                min_valid_nonce: 5,
                actual_nonce: 3,
            },
            StaleNonceTx {
                tx_id: TxId::from_u64(2),
                sender: SenderId::from_u64(7),
                min_valid_nonce: 5,
                actual_nonce: 4,
            },
        ]
    );
    assert_eq!(
        dag.nonce_gaps,
        vec![NonceGapTx {
            tx_id: TxId::from_u64(5),
            sender: SenderId::from_u64(7),
            expected_nonce: 7,
            actual_nonce: 8,
        }]
    );

    // Crucial check: stale wildcard `nonce = 3` did NOT taint valid `nonce = 5` (tx 3, score 1_000)
    // as a wildcard successor, and stale aborts did NOT cascade into valid `nonce = 5, 6`!
    // So `tx 3` (score 1_000) and `tx 4` (score 500) both beat high-fee `tx 6` (score 50)!
    assert_eq!(
        dag.execution_order,
        vec![TxId::from_u64(3), TxId::from_u64(4), TxId::from_u64(6)]
    );
    assert_eq!(dag.receipts[0].reason, OrderingReason::Unanimous);
    assert_eq!(dag.aborted.len(), 3);
    assert!(dag.aborted.iter().any(|a| a.tx_id == TxId::from_u64(1)
        && matches!(
            a.reason,
            AbortReason::StaleNonce {
                min_valid_nonce: 5,
                actual_nonce: 3
            }
        )));
    Ok(())
}

#[test]
fn cadence_u64_max_nonce_boundary_is_overflow_safe() -> ApesResult<()> {
    let reg = linear_registry(&[1])?;
    let txs = [
        make_tx(1, 0, 1, Some(u64::MAX - 2), 10, decl(&[(1, 10)])),
        make_tx(2, 1, 1, Some(u64::MAX - 1), 10, decl(&[(1, 20)])),
        make_tx(3, 2, 1, Some(u64::MAX), 10, decl(&[(1, 30)])),
    ];
    let mut base_nonces = BTreeMap::new();
    base_nonces.insert(SenderId::from_u64(1), u64::MAX - 1);

    let dag = resolve_with_base_nonces(
        &reg,
        &txs,
        &EngineConfig {
            abort_on_nonce_gap: true,
            ..EngineConfig::default()
        },
        &base_nonces,
    )?;
    dag.check_invariants()?;
    assert_eq!(dag.stale_nonces.len(), 1);
    assert!(dag.nonce_gaps.is_empty());
    assert_eq!(
        dag.execution_order,
        vec![TxId::from_u64(2), TxId::from_u64(3)]
    );
    Ok(())
}

#[test]
fn property_cadence_multislot_merges_always_execute_contiguous_valid_nonces() -> ApesResult<()> {
    let reg = linear_registry(&[0, 1, 2, 3])?;
    let mut rng = Rng::new(0xCADE_4CE1_2026);

    for _ in 0..300 {
        let n = ((rng.next_u64() % 24) + 1) as usize;
        let num_senders = (rng.next_u64() % 6) + 1;
        let mut base_nonces = BTreeMap::new();
        let mut used_nonces: BTreeSet<(u64, u64)> = BTreeSet::new();

        for s in 1..=num_senders {
            if rng.next_u64() % 4 != 0 {
                base_nonces.insert(SenderId::from_u64(s), rng.next_u64() % 6);
            }
        }

        let mut txs = Vec::with_capacity(n);
        for i in 0..n {
            let id = (i as u64) + 1;
            let idx = u32::try_from(i).unwrap_or(0);
            let sender = (rng.next_u64() % num_senders) + 1;
            let nonce = if rng.next_u64() % 5 == 0 {
                None
            } else {
                let mut cand = rng.next_u64() % 10;
                while !used_nonces.insert((sender, cand)) {
                    cand += 1;
                }
                Some(cand)
            };
            let fee = u128::from(rng.next_u64() % 20);
            let roll = rng.next_u64() % 8;
            let interactions = if roll == 0 {
                InteractionDeclaration::Wildcard
            } else if roll <= 4 {
                decl(&[(rng.next_u64() % 4, rng.next_u64() % 5)])
            } else {
                let a1 = rng.next_u64() % 4;
                let a2 = (a1 + 1 + (rng.next_u64() % 3)) % 4;
                decl(&[(a1, rng.next_u64() % 5), (a2, rng.next_u64() % 5)])
            };
            let mut tx = make_tx(id, idx, sender, nonce, fee, interactions);
            if rng.next_u64() % 5 == 0 {
                tx.guardrail.abort_on_demotion = true;
            }
            if rng.next_u64() % 6 == 0 {
                tx.guardrail.worst_allowed_rank = Some((rng.next_u64() % 12) as u32);
            }
            txs.push(tx);
        }

        for abort_gaps in [false, true] {
            let cfg = EngineConfig {
                cycle_policy: if rng.next_u64() % 2 == 0 {
                    CycleResolutionPolicy::BaselinePriorityFeeDemotion
                } else {
                    CycleResolutionPolicy::AsymmetricCycleBlame
                },
                strict_registry_check: false,
                enable_guardrails: true,
                abort_on_nonce_gap: abort_gaps,
                partition_lanes: true,
                ..EngineConfig::default()
            };
            let dag = resolve_with_base_nonces(&reg, &txs, &cfg, &base_nonces)?;
            dag.check_invariants()?;

            let by_id: BTreeMap<&TxId, &SequencedTx> = txs.iter().map(|t| (&t.tx_id, t)).collect();

            if abort_gaps {
                // Fundamental EVM execution invariant: for every sender with a known
                // `base_nonce = B`, all executed nonced transactions from that sender must
                // form an exact contiguous sequence `[B, B + 1, ..., B + k - 1]`!
                let mut executed_by_sender: BTreeMap<&SenderId, Vec<u64>> = BTreeMap::new();
                for id in &dag.execution_order {
                    if let Some(&tx) = by_id.get(id)
                        && let Some(nc) = tx.nonce
                    {
                        executed_by_sender.entry(&tx.sender).or_default().push(nc);
                    }
                }
                for (sender, seq) in &executed_by_sender {
                    for pair in seq.windows(2) {
                        assert_eq!(
                            pair[1],
                            pair[0] + 1,
                            "executed nonces had a jump for sender {sender}: {seq:?}"
                        );
                    }
                    if let Some(&base) = base_nonces.get(*sender) {
                        assert_eq!(
                            seq[0], base,
                            "executed nonces did not start at base_nonce {base} for {sender}: {seq:?}"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

// ============================================================================
// 2. Twin-Bucket Condensation Boundary & Guardrail Hub Tests
// ============================================================================

#[test]
fn twin_bucket_double_aborted_hub_preserves_invariants_and_waves() -> ApesResult<()> {
    let reg = linear_registry(&[1])?;
    // Bucket 0 (score 100): `x0` (fee 50, rank 0 => survives) and `x1` (fee 40, rank 1 => aborts!).
    // Bucket 1 (score 10):  `y0` (fee 30, candidate rank 1 => aborts!) and `y1` (fee 20 => survives!).
    let x0 = make_tx(1, 0, 1, None, 50, decl(&[(1, 100)]));
    let mut x1 = make_tx(2, 1, 2, None, 40, decl(&[(1, 100)]));
    x1.guardrail.worst_allowed_rank = Some(0);
    let mut y0 = make_tx(3, 2, 3, None, 30, decl(&[(1, 10)]));
    y0.guardrail.worst_allowed_rank = Some(0);
    let y1 = make_tx(4, 3, 4, None, 20, decl(&[(1, 10)]));

    let dag = resolve(
        &reg,
        &[x0, x1, y0, y1],
        &EngineConfig {
            enable_guardrails: true,
            partition_lanes: true,
            ..EngineConfig::default()
        },
    )?;
    dag.check_invariants()?;
    assert_eq!(
        dag.execution_order,
        vec![TxId::from_u64(1), TxId::from_u64(4)]
    );
    assert!(dag.receipts[0].wave < dag.receipts[1].wave);
    Ok(())
}

#[test]
fn twin_bucket_scope_filters_and_multi_method_unmatched_clauses() -> ApesResult<()> {
    let m1 = MethodId::from_u32(1);
    let m2 = MethodId::from_u32(2);
    let mut reg = PreferenceRegistry::new();

    // App 1 ONLY scores `MultiOpinionOnly` transactions (so a single-declared-app tx on App 1
    // gets `row.len() == 0` even though `entries().len() == 1`!).
    let mut prefs1 = AppPreferences::new(
        app(1),
        1_000,
        vec![ScoringClause {
            matcher: MethodMatcher::Exact(m1.clone()),
            sender_filter: Default::default(),
            scope_filter: ScopeFilter::MultiOpinionOnly,
            coeff_a: 1,
            coeff_b: 0,
        }],
    );
    prefs1.aggregation = ScoreAggregation::Min;
    reg.register(prefs1)?;
    reg.register(AppPreferences::new(
        app(2),
        1_000,
        vec![ScoringClause::linear(
            MethodMatcher::Exact(m2.clone()),
            1,
            0,
        )],
    ))?;

    let t_single_unscored = make_tx(1, 0, 1, None, 100, decl(&[(1, 999)]));
    let t_multi_scored = SequencedTx {
        tx_id: TxId::from_u64(2),
        tx_index: 1,
        sender: SenderId::from_u64(2),
        nonce: None,
        priority_fee: PriorityFee(1),
        interactions: InteractionDeclaration::Declared(vec![
            AppInteraction {
                app_id: app(1),
                methods: vec![DeclaredMethod::new(m1, 50)],
            },
            AppInteraction {
                app_id: app(2),
                methods: vec![DeclaredMethod::new(m2, 50)],
            },
        ]),
        guardrail: DemotionGuardrail::default(),
    };

    let dag = resolve(
        &reg,
        &[t_single_unscored, t_multi_scored],
        &EngineConfig {
            partition_lanes: true,
            ..EngineConfig::default()
        },
    )?;
    dag.check_invariants()?;
    // `t_single_unscored` had no applicable clause on App 1 => unranked => fee 100 beats fee 1,
    // AND both touch App 1 so they must sit in distinct waves!
    assert_eq!(
        dag.execution_order,
        vec![TxId::from_u64(1), TxId::from_u64(2)]
    );
    assert_eq!(dag.receipts[0].reason, OrderingReason::FeeTieBreak);
    assert!(dag.receipts[0].wave < dag.receipts[1].wave);
    Ok(())
}

// ============================================================================
// 3. `AsymmetricCycleBlame` Multi-Nonce Disagreement Bypass & Exploit Fuzzer
// ============================================================================

#[test]
fn asymmetric_blame_defeats_two_nonce_disagreement_trampoline_bypass() -> ApesResult<()> {
    // Apps: 1 = target market M, 2 = Z1, 3 = Z2, 4 = Z3, 5 = Z4.
    let reg = linear_registry(&[1, 2, 3, 4, 5])?;

    // Victim x: single-opinion on M (score 0), high fee = 100.
    let victim_x = make_tx(1, 0, 10, None, 100, decl(&[(1, 0)]));
    // Attacker front-runner y: M = 0 (ties x!), Z2 = 100, Z3 = 0, Z4 = 100, fee = 2.
    let attacker_y = make_tx(
        2,
        1,
        20,
        None,
        2,
        decl(&[(1, 0), (3, 100), (4, 0), (5, 100)]),
    );
    // Attacker helper h: Z2 = 0 (< y), Z1 = 100 (> c1), fee = 2.
    let helper_h = make_tx(3, 2, 21, None, 2, decl(&[(2, 100), (3, 0)]));
    // Attacker c1 (sender 99, nonce 0, fee = 0): Z1 = 0 (< h), Z3 = 100 (> y) => closes SCC {c1, y, h}!
    let decoy_c1 = make_tx(4, 3, 99, Some(0), 0, decl(&[(2, 0), (4, 100)]));
    // Attacker c2 (sender 99, nonce 1, fee = 0): M = 100 (> x!), Z4 = 0 (< y on Z4, > y on M =>
    // DISAGREEMENT with y, so c2 stays OUTSIDE the SCC {c1, y, h}!).
    let decoy_c2 = make_tx(5, 4, 99, Some(1), 0, decl(&[(1, 100), (5, 0)]));

    let batch = [victim_x, attacker_y, helper_h, decoy_c1, decoy_c2];
    let pos = |order: &[TxId], id: u64| order.iter().position(|t| t == &TxId::from_u64(id));

    // Under Baseline MIP 605, demoting `c1` imposes `y -> c1`, chaining `y -> c1 -(nonce)-> c2 -> x`
    // so `y` (fee 2) front-runs `x` (fee 100)!
    let baseline = resolve(&reg, &batch, &EngineConfig::default())?;
    baseline.check_invariants()?;
    assert!(pos(&baseline.execution_order, 2) < pos(&baseline.execution_order, 1));

    // Under `AsymmetricCycleBlame`, demoting `c1` also strips outgoing unanimity links of `c1`'s
    // downstream nonce chain (`c2 -> x`), so victim `x` (fee 100) executes BEFORE attacker `y` (fee 2)!
    let defended = resolve(
        &reg,
        &batch,
        &EngineConfig {
            cycle_policy: CycleResolutionPolicy::AsymmetricCycleBlame,
            partition_lanes: true,
            ..EngineConfig::default()
        },
    )?;
    defended.check_invariants()?;
    assert!(pos(&defended.execution_order, 1) < pos(&defended.execution_order, 2));
    Ok(())
}

#[test]
fn property_asymmetric_blame_blocks_cyclic_helper_bridges_and_single_opinion_scope_blocks_acyclic()
-> ApesResult<()> {
    // Part A: Fuzz 200 randomized Figure-6-style cyclic helper topologies on target market M (`app 1`)
    // + helper contracts `Z1..Z5` (`apps 2..=6`):
    // - Victim `x` is single-opinion on M with score `50` and high priority fee `500`.
    // - Attacker `y` touches `(M <= 50, Z_end)` with low fee `1..=20` (`Z_end` in `5..=6`).
    // - Attacker injects `2..=7` arbitrary decoy/helper/sybil transactions where any tx touching M
    //   uses entry helpers `2..=4` (disjoint from `Z_end`, so any `c` outscoring `x` on M also
    //   unanimously dominates `y` on `{M}`, forcing any `y ~> c` path to close a cycle!), plus
    //   pure helper bridges across `2..=6`, sybil singles, and multi-nonce chains, all fee `< 50`.
    // Property: Under `AsymmetricCycleBlame`, low-fee attacker `y` NEVER front-runs victim `x`!
    let reg = linear_registry(&[1, 2, 3, 4, 5, 6])?;
    let mut rng = Rng::new(0xA571_F022_BEEF);

    for trial in 0..200 {
        let mut txs = Vec::new();
        txs.push(make_tx(1, 0, 1, None, 500, decl(&[(1, 50)])));

        let y_m_score = if rng.next_u64() % 2 == 0 { 50 } else { 20 };
        let z_end = 5 + (rng.next_u64() % 2); // helper 5 or 6
        let y_decl = decl(&[(1, y_m_score), (z_end, rng.next_u64() % 200)]);
        txs.push(make_tx(
            2,
            1,
            100,
            None,
            u128::from((rng.next_u64() % 20) + 1),
            y_decl,
        ));

        let extra = ((rng.next_u64() % 6) + 2) as usize;
        let mut atk_nonces = [0u64; 3];
        for k in 0..extra {
            let id = (k as u64) + 3;
            let idx = u32::try_from(k + 2).unwrap_or(0);
            let sender_slot = (rng.next_u64() % 3) as usize;
            let sender = 200 + (sender_slot as u64);
            let nonce = if rng.next_u64() % 3 == 0 {
                let n = atk_nonces[sender_slot];
                atk_nonces[sender_slot] += 1;
                Some(n)
            } else {
                None
            };
            let fee = u128::from(rng.next_u64() % 40);

            let touches_m = rng.next_u64() % 3 == 0;
            let pairs: Vec<(u64, u64)> = if touches_m {
                // Decoy on M + entry helper in 2..=4 (disjoint from y's `z_end` in 5..=6).
                let z_entry = 2 + (rng.next_u64() % 3);
                vec![
                    (1, (rng.next_u64() % 4) * 50),
                    (z_entry, (rng.next_u64() % 4) * 50),
                ]
            } else {
                // Pure helper bridge or sybil single across helpers 2..=6.
                let deg = ((rng.next_u64() % 2) + 1) as usize;
                let mut apps = BTreeSet::new();
                while apps.len() < deg {
                    apps.insert(2 + (rng.next_u64() % 5));
                }
                apps.into_iter()
                    .map(|a| (a, (rng.next_u64() % 4) * 50))
                    .collect()
            };
            txs.push(make_tx(id, idx, sender, nonce, fee, decl(&pairs)));
        }

        let dag = resolve(
            &reg,
            &txs,
            &EngineConfig {
                cycle_policy: CycleResolutionPolicy::AsymmetricCycleBlame,
                partition_lanes: true,
                ..EngineConfig::default()
            },
        )?;
        dag.check_invariants()?;

        let pos_x = dag
            .execution_order
            .iter()
            .position(|t| t == &TxId::from_u64(1));
        let pos_y = dag
            .execution_order
            .iter()
            .position(|t| t == &TxId::from_u64(2));
        assert!(
            pos_x < pos_y,
            "trial {trial}: low-fee attacker y front-ran high-fee victim x! order={:?}",
            dag.execution_order
        );
    }

    // Part B: Acyclic multi-app disagreement bridge (`y -> h -> c -> x` with ZERO cycles!)
    // and its defense via `ScopeFilter::SingleOpinionOnly` on M's high-priority cancel clause.
    let acyclic_bridge = [
        make_tx(1, 0, 1, None, 500, decl(&[(1, 50)])), // victim x on M (fee 500)
        make_tx(2, 1, 2, None, 2, decl(&[(1, 50), (3, 100), (4, 100)])), // y on (M, Z2, Z3), fee 2
        make_tx(3, 2, 3, None, 0, decl(&[(3, 0), (2, 100)])), // h on (Z2, Z1): y -> h
        make_tx(4, 3, 4, None, 0, decl(&[(2, 0), (4, 0), (1, 150)])), // c on (Z1, Z3, M): h -> c -> x, disagrees with y!
    ];
    let unprotected_dag = resolve(&reg, &acyclic_bridge, &EngineConfig::default())?;
    unprotected_dag.check_invariants()?;
    assert_eq!(unprotected_dag.sccs_detected, 0); // Acyclic!

    // Now protect M (`app 1`) with `ScopeFilter::SingleOpinionOnly` for high scores (MIP 605 §3.2):
    let mut guarded_reg = PreferenceRegistry::new();
    guarded_reg.register(AppPreferences::new(
        app(1),
        10_000_000,
        vec![
            ScoringClause {
                matcher: MethodMatcher::AnyMethod,
                sender_filter: Default::default(),
                scope_filter: ScopeFilter::SingleOpinionOnly,
                coeff_a: 1,
                coeff_b: 0,
            },
            ScoringClause {
                matcher: MethodMatcher::AnyMethod,
                sender_filter: Default::default(),
                scope_filter: ScopeFilter::MultiOpinionOnly,
                coeff_a: 0,
                coeff_b: 0,
            },
        ],
    ))?;
    for z in 2..=4 {
        guarded_reg.register(AppPreferences::new(
            app(z),
            10_000_000,
            vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
        ))?;
    }
    let scope_defended = resolve(&guarded_reg, &acyclic_bridge, &EngineConfig::default())?;
    scope_defended.check_invariants()?;
    let pos_x = scope_defended
        .execution_order
        .iter()
        .position(|t| t == &TxId::from_u64(1));
    let pos_y = scope_defended
        .execution_order
        .iter()
        .position(|t| t == &TxId::from_u64(2));
    assert!(pos_x < pos_y);
    Ok(())
}

// ============================================================================
// 4. APES-06 Batch Demotion & Hard Per-Block Cap Strict Permutation Invariance
// ============================================================================

#[test]
fn property_batch_demotion_and_cap_fallback_strict_permutation_invariance() -> ApesResult<()> {
    let reg = linear_registry(&[0, 1, 2, 3, 4, 5])?;
    let mut rng = Rng::new(0xA9E5_06BA_7C64);

    for trial in 0..400 {
        let n = 14 + ((rng.next_u64() % 18) as usize); // 14..=31 txs per trial (rich multi-SCCs)
        let mut txs = Vec::with_capacity(n);
        let mut sender_nonces = [0u64; 8];

        for i in 0..n {
            let id = (i as u64) + 1;
            let idx = u32::try_from(i).unwrap_or(0);
            let sender_slot = (rng.next_u64() % 8) as usize;
            let sender = (sender_slot as u64) + 1;
            let nonce = if rng.next_u64() % 3 == 0 {
                let nc = sender_nonces[sender_slot];
                sender_nonces[sender_slot] += 1;
                Some(nc)
            } else {
                None
            };
            let fee = u128::from(rng.next_u64() % 50);

            let kind = rng.next_u64() % 10;
            let interactions = if kind == 0 {
                InteractionDeclaration::Wildcard
            } else if kind <= 4 {
                // Single-opinion (eligible for twin-bucket condensation when un-nonced)
                decl(&[(rng.next_u64() % 6, (rng.next_u64() % 6) * 20)])
            } else {
                // Multi-opinion across 2 or 3 apps to form multiple overlapping & disjoint SCCs
                let deg = if kind <= 8 { 2 } else { 3 };
                let mut apps = BTreeSet::new();
                while apps.len() < deg {
                    apps.insert(rng.next_u64() % 6);
                }
                let pairs: Vec<(u64, u64)> = apps
                    .into_iter()
                    .map(|a| (a, (rng.next_u64() % 6) * 20))
                    .collect();
                decl(&pairs)
            };

            let mut tx = make_tx(id, idx, sender, nonce, fee, interactions);
            if rng.next_u64() % 9 == 0 {
                tx.guardrail.max_rank_slippage = Some((rng.next_u64() % 6) as u32);
            }
            txs.push(tx);
        }

        let mut shuffled = txs.clone();
        for k in (1..shuffled.len()).rev() {
            let j = (rng.next_u64() as usize) % (k + 1);
            shuffled.swap(k, j);
        }

        let policy = if trial % 2 == 0 {
            CycleResolutionPolicy::BaselinePriorityFeeDemotion
        } else {
            CycleResolutionPolicy::AsymmetricCycleBlame
        };

        let configs = [
            // Adaptive batch demotion (`batch_size = 64`)
            EngineConfig {
                cycle_policy: policy,
                demotion_batch_size: 64,
                enable_guardrails: true,
                partition_lanes: true,
                ..EngineConfig::default()
            },
            // Hard DoS cap (`cap = 0` or `cap = 1` or `cap = 2` -> forces `collapse_scc_to_default_order`
            // across multiple simultaneous SCCs!)
            EngineConfig {
                cycle_policy: policy,
                demotion_batch_size: 1,
                max_demotions_per_block: Some((trial % 3) as u32),
                enable_guardrails: true,
                partition_lanes: true,
                ..EngineConfig::default()
            },
            // Combined `batch_size = 64` + `max_demotions_per_block = Some(1)`
            EngineConfig {
                cycle_policy: policy,
                demotion_batch_size: 64,
                max_demotions_per_block: Some(1),
                enable_guardrails: true,
                partition_lanes: true,
                ..EngineConfig::default()
            },
        ];

        for cfg in &configs {
            let dag = resolve(&reg, &txs, cfg)?;
            dag.check_invariants()?;

            let dag_shuf = resolve(&reg, &shuffled, cfg)?;
            dag_shuf.check_invariants()?;

            assert_eq!(
                dag_shuf.execution_order, dag.execution_order,
                "trial {trial} execution_order diverged under shuffle for cfg {cfg:?}"
            );
            assert_eq!(
                dag_shuf.receipts, dag.receipts,
                "trial {trial} receipts diverged under shuffle for cfg {cfg:?}"
            );
            assert_eq!(
                dag_shuf.aborted, dag.aborted,
                "trial {trial} aborted diverged under shuffle for cfg {cfg:?}"
            );
            assert_eq!(dag_shuf.waves, dag.waves);
            assert_eq!(dag_shuf.lanes, dag.lanes);
            assert_eq!(dag_shuf.sccs_detected, dag.sccs_detected);
            assert_eq!(dag_shuf.demotions_applied, dag.demotions_applied);
            assert_eq!(
                dag_shuf.sccs_fallback_collapsed,
                dag.sccs_fallback_collapsed
            );
        }
    }

    Ok(())
}
