//! Quantitative simulations applying four production ACE (Application-Controlled Execution)
//! lessons from Jito's BAM (Block Assembly Marketplace) to Monad's APES (MIP 605) and
//! Cadence Multiple Concurrent Proposers (MCP):
//!
//! 1. **Sub-Slot Expiry / Rank-Slippage TTL** (`simulate_subslot_ttl`)
//! 2. **Multi-Proposer "Censorship-Resistance Tax" & Duplicate-Copy Economics**
//!    (`simulate_cadence_censorship_tax`)
//! 3. **Verifiable Sequencing Receipts & 1-Byte EVM Status Word**
//!    (`simulate_verifiable_receipts`)
//! 4. **Plugin Fee / Priority-Tax Alignment & Multi-Opinion Score-Band Fee Floors**
//!    (`simulate_priority_tax_alignment`)

use std::collections::{BTreeMap, BTreeSet};

use apes_core::{
    ApesResult, AppId, AppInteraction, AppPreferences, CycleResolutionPolicy, DeclaredMethod,
    DecodedReceiptStatusByte, DemotionGuardrail, EngineConfig, InteractionDeclaration,
    MethodMatcher, MultiOpinionFeeFloor, PreferenceRegistry, PriorityFee, Score, ScoringClause,
    SenderFilter, SenderId, SequencedTx, SequencingProvenance, TxId, resolve,
};
use serde::{Deserialize, Serialize};

use crate::selectors;

/// Small deterministic xorshift64 PRNG (zero OS randomness or wall-clock dependencies).
struct XorShift64(u64);

impl XorShift64 {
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

// ============================================================================
// Study 1: Sub-Slot Expiry / Rank-Slippage TTL
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubSlotTtlPolicyRow {
    pub policy_name: String,
    pub total_slots: u32,
    /// Victim executed AHEAD of the attacker/sniper (optimal fill, $0 adverse selection).
    pub protected_optimal_fills: u32,
    /// Victim executed BEHIND the cycle attacker in degraded/stale state ($1,200 toxic loss/fill).
    pub degraded_toxic_fills: u32,
    /// Victim cleanly aborted pre-execution by its sub-slot guardrail ($0 toxic fill loss).
    pub clean_ttl_aborts: u32,
    /// Degraded toxic execution rate in basis points (`10_000 = 100.00%`).
    pub degraded_fill_rate_bps: u32,
    /// Cumulative adverse-selection loss in USD (`$1,200` per degraded fill).
    pub cumulative_toxic_loss_usd: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubSlotTtlReport {
    pub total_slots: u32,
    pub figure6_single_opinion_slots: u32,
    pub multi_app_router_cycle_slots: u32,
    pub loss_per_toxic_fill_usd: u64,
    pub rows: Vec<SubSlotTtlPolicyRow>,
}

/// Simulates `100` adversarial cycle-injection slots (`50` MIP 605 Figure-6 helper-cycle attacks
/// against a single-opinion victim `x`, plus `50` multi-app contention cycles directly demoting a
/// 2-DEX router victim `r`), comparing degraded execution rates and toxic fill losses across
/// four guardrail & cycle-blame regimes.
pub fn simulate_subslot_ttl() -> ApesResult<SubSlotTtlReport> {
    const TOTAL_SLOTS: u32 = 100;
    const LOSS_PER_TOXIC_FILL_USD: u64 = 1_200;

    let market_m = AppId::from_u64(0x1000);
    let dex_b = AppId::from_u64(0x1001);
    let helper_z1 = AppId::from_u64(0x2001);
    let helper_z2 = AppId::from_u64(0x2002);

    let mut reg = PreferenceRegistry::new();
    reg.register(AppPreferences::new(
        market_m.clone(),
        10_000,
        vec![
            ScoringClause::linear(MethodMatcher::Exact(selectors::CANCEL), 0, 100),
            ScoringClause::linear(MethodMatcher::Exact(selectors::ORDER), 1, 0),
        ],
    ))?;
    reg.register(AppPreferences::new(
        dex_b.clone(),
        10_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;
    reg.register(AppPreferences::new(
        helper_z1.clone(),
        10_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;
    reg.register(AppPreferences::new(
        helper_z2.clone(),
        10_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;

    let regimes: [(&str, CycleResolutionPolicy, bool, DemotionGuardrail); 4] = [
        (
            "Baseline MIP 605 (no TTL)",
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
            false,
            DemotionGuardrail::default(),
        ),
        (
            "Baseline + abort_on_demotion only",
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
            true,
            DemotionGuardrail {
                abort_on_demotion: true,
                ..DemotionGuardrail::default()
            },
        ),
        (
            "Baseline + Sub-Slot Rank-Slippage TTL (max_slip=1)",
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
            true,
            DemotionGuardrail {
                abort_on_demotion: true,
                max_rank_slippage: Some(1),
                ..DemotionGuardrail::default()
            },
        ),
        (
            "AsymmetricCycleBlame + Sub-Slot Rank-Slippage TTL",
            CycleResolutionPolicy::AsymmetricCycleBlame,
            true,
            DemotionGuardrail {
                abort_on_demotion: true,
                max_rank_slippage: Some(1),
                ..DemotionGuardrail::default()
            },
        ),
    ];

    let mut rows = Vec::with_capacity(regimes.len());
    for (name, cycle_policy, enable_guardrails, victim_guardrail) in regimes {
        let mut rng = XorShift64::new(0xBA11_7710_2026);
        let mut protected_optimal_fills = 0u32;
        let mut degraded_toxic_fills = 0u32;
        let mut clean_ttl_aborts = 0u32;

        let cfg = EngineConfig {
            cycle_policy,
            strict_registry_check: true,
            enable_guardrails,
            ..EngineConfig::default()
        };

        for slot in 0..TOTAL_SLOTS {
            let victim_id = TxId::from_u64(1);
            let sniper_id = TxId::from_u64(3);
            let victim_fee = 100 + u128::from(rng.next_u64() % 150);

            let txs = if slot < 50 {
                // Workload A (50 slots): Single-opinion victim `x` vs. MIP 605 Figure-6 cycle `{c, y, h}`.
                // Notice `x` is NEVER directly demoted (`demotion_count == 0`), yet `x` slips from
                // `default_rank = 0` to `execution_rank = 3` behind `y` under Baseline!
                vec![
                    SequencedTx {
                        tx_id: victim_id.clone(),
                        tx_index: 0,
                        sender: SenderId::from_u64(0x1111),
                        nonce: None,
                        priority_fee: PriorityFee(victim_fee),
                        interactions: InteractionDeclaration::Declared(vec![AppInteraction {
                            app_id: market_m.clone(),
                            methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                        }]),
                        guardrail: victim_guardrail,
                    },
                    SequencedTx {
                        tx_id: TxId::from_u64(2),
                        tx_index: 1,
                        sender: SenderId::from_u64(0xdead),
                        nonce: None,
                        priority_fee: PriorityFee(0),
                        interactions: InteractionDeclaration::Declared(vec![
                            AppInteraction {
                                app_id: market_m.clone(),
                                methods: vec![DeclaredMethod::new(selectors::CANCEL, 0)],
                            },
                            AppInteraction {
                                app_id: helper_z1.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                            },
                        ]),
                        guardrail: DemotionGuardrail::default(),
                    },
                    SequencedTx {
                        tx_id: sniper_id.clone(),
                        tx_index: 2,
                        sender: SenderId::from_u64(0xdead),
                        nonce: None,
                        priority_fee: PriorityFee(2),
                        interactions: InteractionDeclaration::Declared(vec![
                            AppInteraction {
                                app_id: market_m.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                            },
                            AppInteraction {
                                app_id: helper_z2.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 100)],
                            },
                        ]),
                        guardrail: DemotionGuardrail::default(),
                    },
                    SequencedTx {
                        tx_id: TxId::from_u64(4),
                        tx_index: 3,
                        sender: SenderId::from_u64(0xdead),
                        nonce: None,
                        priority_fee: PriorityFee(2),
                        interactions: InteractionDeclaration::Declared(vec![
                            AppInteraction {
                                app_id: helper_z1.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 100)],
                            },
                            AppInteraction {
                                app_id: helper_z2.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                            },
                        ]),
                        guardrail: DemotionGuardrail::default(),
                    },
                ]
            } else {
                // Workload B (50 slots): Multi-app router victim `r` (`M: 100, B: 0`, fee = 80..95)
                // directly trapped in a 3-app cycle with higher-fee sniper legs (`sniper_id`, `tx 4`),
                // causing `r` itself to be demoted (`demotion_count == 1`) behind `sniper_id`.
                let router_fee = 80 + u128::from(rng.next_u64() % 15);
                vec![
                    SequencedTx {
                        tx_id: victim_id.clone(),
                        tx_index: 0,
                        sender: SenderId::from_u64(0x2222),
                        nonce: None,
                        priority_fee: PriorityFee(router_fee),
                        interactions: InteractionDeclaration::Declared(vec![
                            AppInteraction {
                                app_id: market_m.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 100)],
                            },
                            AppInteraction {
                                app_id: dex_b.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                            },
                        ]),
                        guardrail: victim_guardrail,
                    },
                    SequencedTx {
                        tx_id: sniper_id.clone(),
                        tx_index: 1,
                        sender: SenderId::from_u64(0xbeef),
                        nonce: None,
                        priority_fee: PriorityFee(router_fee + 25),
                        interactions: InteractionDeclaration::Declared(vec![
                            AppInteraction {
                                app_id: dex_b.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 100)],
                            },
                            AppInteraction {
                                app_id: helper_z1.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                            },
                        ]),
                        guardrail: DemotionGuardrail::default(),
                    },
                    SequencedTx {
                        tx_id: TxId::from_u64(4),
                        tx_index: 2,
                        sender: SenderId::from_u64(0xbeef),
                        nonce: None,
                        priority_fee: PriorityFee(router_fee + 25),
                        interactions: InteractionDeclaration::Declared(vec![
                            AppInteraction {
                                app_id: helper_z1.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 100)],
                            },
                            AppInteraction {
                                app_id: market_m.clone(),
                                methods: vec![DeclaredMethod::new(selectors::ORDER, 10)],
                            },
                        ]),
                        guardrail: DemotionGuardrail::default(),
                    },
                ]
            };

            let dag = resolve(&reg, &txs, &cfg)?;
            dag.check_invariants()?;

            if dag.aborted.iter().any(|a| a.tx_id == victim_id) {
                clean_ttl_aborts += 1;
            } else {
                let pos_victim = dag.execution_order.iter().position(|id| id == &victim_id);
                let pos_sniper = dag.execution_order.iter().position(|id| id == &sniper_id);
                if pos_victim < pos_sniper {
                    protected_optimal_fills += 1;
                } else {
                    degraded_toxic_fills += 1;
                }
            }
        }

        let degraded_fill_rate_bps = (degraded_toxic_fills * 10_000) / TOTAL_SLOTS;
        let cumulative_toxic_loss_usd = u64::from(degraded_toxic_fills) * LOSS_PER_TOXIC_FILL_USD;
        rows.push(SubSlotTtlPolicyRow {
            policy_name: name.to_owned(),
            total_slots: TOTAL_SLOTS,
            protected_optimal_fills,
            degraded_toxic_fills,
            clean_ttl_aborts,
            degraded_fill_rate_bps,
            cumulative_toxic_loss_usd,
        });
    }

    Ok(SubSlotTtlReport {
        total_slots: TOTAL_SLOTS,
        figure6_single_opinion_slots: 50,
        multi_app_router_cycle_slots: 50,
        loss_per_toxic_fill_usd: LOSS_PER_TOXIC_FILL_USD,
        rows,
    })
}

// ============================================================================
// Study 2: Multi-Proposer "Censorship-Resistance Tax" & Duplicate-Copy Economics
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CadenceFanoutRow {
    /// Proposer collusion / exclusion-bribe acceptance probability in basis points (`2500 = 25%`).
    pub collusion_prob_bps: u32,
    /// Number of concurrent proposers `k in 1..=5` to whom the keeper broadcasts `ORACLE_UPDATE`.
    pub fanout_k: u32,
    pub total_slots: u32,
    /// Slots where all `k` contacted proposers censored the update, letting `SWAP` snipe the stale quote.
    pub sniped_slots: u32,
    /// Empirical stale-quote snipe rate in basis points (`10_000 = 100.00%`).
    pub snipe_rate_bps: u32,
    /// Average gas billed per slot when duplicate MCP copies pay full `45,000` execution gas.
    pub avg_gas_unrefunded: u64,
    /// Average gas billed per slot when redundant MCP copies pay only `4,000` header/sig-verify gas.
    pub avg_gas_dedup_refunded: u64,
    /// Mean total economic cost per slot (adverse selection + gas at `100 gwei`, `$200/MON`, in cents)
    /// under unrefunded duplicate gas.
    pub expected_cost_cents_unrefunded: u64,
    /// Mean total economic cost per slot (in cents) under protocol-deduplicated duplicate refund.
    pub expected_cost_cents_dedup_refunded: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CadenceCensorshipReport {
    pub concurrent_proposers: u32,
    pub slots_per_point: u32,
    pub lvr_loss_per_snipe_cents: u64,
    pub base_update_exec_gas: u64,
    pub duplicate_header_gas: u64,
    pub rows: Vec<CadenceFanoutRow>,
}

/// Simulates Monad Cadence MCP ($P = 5$ concurrent proposers per slot) over `500` seeded slots
/// per `(q, k)` point (`q in {10%, 25%, 40%}`, `k in 1..=5`), merging surviving proposals and
/// running `apes_core::resolve` on the deduplicated slot batch.
pub fn simulate_cadence_censorship_tax() -> ApesResult<CadenceCensorshipReport> {
    const PROPOSERS: u32 = 5;
    const SLOTS: u32 = 500;
    // $500.00 LVR loss if an oracle update is excluded for the slot = 50,000 cents.
    const LVR_LOSS_PER_SNIPE_CENTS: u64 = 50_000;
    // 45,000 execution gas for primary oracle update; 4,000 bytes/sig-verify translation gas per duplicate.
    // Valued at 100 gwei total fee and $200/MON => 1,000 gas = 2 cents (`gas * 2 / 1_000` cents;
    // to make multi-update keeper cadence realistic—e.g. 25 updates/sec across 10 pairs—we report
    // per-slot gas directly AND a 100-pair market-maker slot portfolio cost in cents!).
    const BASE_EXEC_GAS: u64 = 45_000;
    const DUP_HEADER_GAS: u64 = 4_000;
    // Cost scale: 100 active quoted markets per slot at 100 gwei & $200/MON => 1,000 gas/market = 200 cents/slot.
    // Equivalently: `gas_cost_cents(gas) = (gas * 200) / 1_000 = gas / 5` cents across the 100-market portfolio!
    let gas_portfolio_cents = |gas: u64| -> u64 { gas / 5 };

    let amm = AppId::from_u64(0xa111);
    let mut reg = PreferenceRegistry::new();
    reg.register(AppPreferences::new(
        amm.clone(),
        10_000,
        vec![
            ScoringClause::linear(MethodMatcher::Exact(selectors::ORACLE_UPDATE), 0, 1_000_000),
            ScoringClause::linear(MethodMatcher::Exact(selectors::SWAP), 1, 0),
        ],
    ))?;

    let cfg = EngineConfig::default();
    let mut rows = Vec::new();

    for &q_bps in &[1_000u32, 2_500, 4_000] {
        for fanout_k in 1..=PROPOSERS {
            let mut rng =
                XorShift64::new(0xCADE_4CE0_0000 ^ (u64::from(q_bps) << 16) ^ u64::from(fanout_k));
            let mut sniped_slots = 0u32;
            let mut sum_unrefunded_gas = 0u64;
            let mut sum_dedup_gas = 0u64;

            for slot in 0..SLOTS {
                // Arbitrageur broadcasts `SWAP` (50 gwei) to all 5 proposers; keeper broadcasts
                // `ORACLE_UPDATE` (1 gwei, nonce = slot) to `fanout_k` proposers.
                let mut included_update_copies = 0u32;
                for _p in 0..fanout_k {
                    let roll = (rng.next_u64() % 10_000) as u32;
                    let censored = roll < q_bps;
                    if !censored {
                        included_update_copies += 1;
                    }
                }

                // Cadence MCP slot merger deduplicates identical `(sender, nonce)` across the 5
                // proposer lists before APES sequencing runs.
                let mut merged_batch = vec![SequencedTx {
                    tx_id: TxId::from_u64(1),
                    tx_index: 0,
                    sender: SenderId::from_u64(0xbeef),
                    nonce: Some(u64::from(slot)),
                    priority_fee: PriorityFee(50),
                    interactions: InteractionDeclaration::Declared(vec![AppInteraction {
                        app_id: amm.clone(),
                        methods: vec![DeclaredMethod::new(selectors::SWAP, 30)],
                    }]),
                    guardrail: DemotionGuardrail::default(),
                }];

                if included_update_copies > 0 {
                    merged_batch.push(SequencedTx {
                        tx_id: TxId::from_u64(2),
                        tx_index: 1,
                        sender: SenderId::from_u64(0x0aac1e),
                        nonce: Some(u64::from(slot)),
                        priority_fee: PriorityFee(1),
                        interactions: InteractionDeclaration::Declared(vec![AppInteraction {
                            app_id: amm.clone(),
                            methods: vec![DeclaredMethod::new(selectors::ORACLE_UPDATE, 0)],
                        }]),
                        guardrail: DemotionGuardrail::default(),
                    });
                }

                let dag = resolve(&reg, &merged_batch, &cfg)?;
                dag.check_invariants()?;

                let swap_first = dag.execution_order.first() == Some(&TxId::from_u64(1));
                if swap_first {
                    sniped_slots += 1;
                }

                // Under unrefunded MCP duplicate billing, every included copy (or submitted copy
                // when pre-charged) bills full `BASE_EXEC_GAS`; under protocol deduplication,
                // the first included copy bills `BASE_EXEC_GAS` and the remaining `(m - 1)` copies
                // bill only `DUP_HEADER_GAS`.
                let m = u64::from(included_update_copies);
                let unrefunded_gas = m * BASE_EXEC_GAS;
                let dedup_gas = if m == 0 {
                    0
                } else {
                    BASE_EXEC_GAS + (m - 1) * DUP_HEADER_GAS
                };
                sum_unrefunded_gas += unrefunded_gas;
                sum_dedup_gas += dedup_gas;
            }

            let snipe_rate_bps = (sniped_slots * 10_000) / SLOTS;
            let avg_gas_unrefunded = sum_unrefunded_gas / u64::from(SLOTS);
            let avg_gas_dedup_refunded = sum_dedup_gas / u64::from(SLOTS);
            let avg_lvr_cents =
                (u64::from(sniped_slots) * LVR_LOSS_PER_SNIPE_CENTS) / u64::from(SLOTS);

            rows.push(CadenceFanoutRow {
                collusion_prob_bps: q_bps,
                fanout_k,
                total_slots: SLOTS,
                sniped_slots,
                snipe_rate_bps,
                avg_gas_unrefunded,
                avg_gas_dedup_refunded,
                expected_cost_cents_unrefunded: avg_lvr_cents
                    + gas_portfolio_cents(avg_gas_unrefunded),
                expected_cost_cents_dedup_refunded: avg_lvr_cents
                    + gas_portfolio_cents(avg_gas_dedup_refunded),
            });
        }
    }

    Ok(CadenceCensorshipReport {
        concurrent_proposers: PROPOSERS,
        slots_per_point: SLOTS,
        lvr_loss_per_snipe_cents: LVR_LOSS_PER_SNIPE_CENTS,
        base_update_exec_gas: BASE_EXEC_GAS,
        duplicate_header_gas: DUP_HEADER_GAS,
        rows,
    })
}

// ============================================================================
// Study 3: Verifiable Sequencing Receipts (BAM Attestations -> 1-Byte Status Word)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptAuditEntry {
    pub tx_id: TxId,
    pub label: String,
    pub execution_rank: u32,
    pub provenance: SequencingProvenance,
    pub status_byte_hex: String,
    pub decoded: DecodedReceiptStatusByte,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiableReceiptsReport {
    pub permutation_trials_verified: u32,
    pub all_five_provenance_tags_covered: bool,
    pub bytes_per_50k_block: usize,
    pub entries: Vec<ReceiptAuditEntry>,
}

/// Executes a mixed institutional CLOB + multi-DEX router + legacy wildcard block covering all
/// five `SequencingProvenance` variants, verifies 1-byte `status_byte` round-trip decoding, and
/// checks bit-for-bit receipt invariance across 32 random input permutations.
pub fn simulate_verifiable_receipts() -> ApesResult<VerifiableReceiptsReport> {
    let app_clob = AppId::from_u64(1);
    let app_amm_b = AppId::from_u64(2);
    let app_amm_c = AppId::from_u64(3);
    let app_isolated = AppId::from_u64(4);

    let mut reg = PreferenceRegistry::new();
    for a in [&app_clob, &app_amm_b, &app_amm_c, &app_isolated] {
        reg.register(AppPreferences::new(
            a.clone(),
            1_000_000,
            vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
        ))?;
    }

    let decl = |pairs: &[(AppId, u64)]| {
        InteractionDeclaration::Declared(
            pairs
                .iter()
                .map(|(a, v)| AppInteraction {
                    app_id: a.clone(),
                    methods: vec![DeclaredMethod::new(selectors::ORDER, *v)],
                })
                .collect(),
        )
    };

    let labels: BTreeMap<TxId, &str> = BTreeMap::from([
        (TxId::from_u64(101), "Maker JIT Cancel (1 gwei, high score)"),
        (TxId::from_u64(102), "Cross-Venue Arb Leg A (50 gwei)"),
        (TxId::from_u64(103), "Cross-Venue Arb Leg B (40 gwei)"),
        (
            TxId::from_u64(104),
            "Low-Fee Cycle-Closing Arb Leg C (5 gwei)",
        ),
        (
            TxId::from_u64(105),
            "Isolated Vault Rebalance (20 gwei, tie-break)",
        ),
        (TxId::from_u64(106), "Legacy Unannotated Router (Wildcard)"),
        (
            TxId::from_u64(107),
            "Same-EOA Follow-up Order After Wildcard",
        ),
    ]);

    let batch = vec![
        SequencedTx {
            tx_id: TxId::from_u64(101),
            tx_index: 0,
            sender: SenderId::from_u64(1),
            nonce: None,
            priority_fee: PriorityFee(1),
            interactions: decl(&[(app_clob.clone(), 500)]),
            guardrail: DemotionGuardrail::default(),
        },
        SequencedTx {
            tx_id: TxId::from_u64(102),
            tx_index: 1,
            sender: SenderId::from_u64(2),
            nonce: None,
            priority_fee: PriorityFee(50),
            interactions: decl(&[(app_clob.clone(), 100), (app_amm_b.clone(), 0)]),
            guardrail: DemotionGuardrail::default(),
        },
        SequencedTx {
            tx_id: TxId::from_u64(103),
            tx_index: 2,
            sender: SenderId::from_u64(3),
            nonce: None,
            priority_fee: PriorityFee(40),
            interactions: decl(&[(app_amm_b, 100), (app_amm_c.clone(), 0)]),
            guardrail: DemotionGuardrail::default(),
        },
        SequencedTx {
            tx_id: TxId::from_u64(104),
            tx_index: 3,
            sender: SenderId::from_u64(4),
            nonce: None,
            priority_fee: PriorityFee(5),
            interactions: decl(&[(app_amm_c, 100), (app_clob, 0)]),
            guardrail: DemotionGuardrail::default(),
        },
        SequencedTx {
            tx_id: TxId::from_u64(105),
            tx_index: 4,
            sender: SenderId::from_u64(5),
            nonce: None,
            priority_fee: PriorityFee(20),
            interactions: decl(&[(app_isolated.clone(), 10)]),
            guardrail: DemotionGuardrail::default(),
        },
        SequencedTx {
            tx_id: TxId::from_u64(106),
            tx_index: 5,
            sender: SenderId::from_u64(9),
            nonce: Some(0),
            priority_fee: PriorityFee(99),
            interactions: InteractionDeclaration::Wildcard,
            guardrail: DemotionGuardrail::default(),
        },
        SequencedTx {
            tx_id: TxId::from_u64(107),
            tx_index: 6,
            sender: SenderId::from_u64(9),
            nonce: Some(1),
            priority_fee: PriorityFee(99),
            interactions: decl(&[(app_isolated, 999)]),
            guardrail: DemotionGuardrail::default(),
        },
    ];

    let cfg = EngineConfig {
        partition_lanes: true,
        ..EngineConfig::default()
    };
    let dag = resolve(&reg, &batch, &cfg)?;
    dag.check_invariants()?;

    // Verify 32 random permutations produce bit-identical `receipts` (including `scc_id` and `status_byte`).
    let mut rng = XorShift64::new(0xA0D1_77A1_5EED);
    let trials = 32u32;
    for _ in 0..trials {
        let mut shuf = batch.clone();
        for i in (1..shuf.len()).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            shuf.swap(i, j);
        }
        let dag_s = resolve(&reg, &shuf, &cfg)?;
        dag_s.check_invariants()?;
        if dag_s.receipts != dag.receipts {
            return Err(apes_core::ApesError::DagInvariant(
                "receipt provenance or status_byte diverged under permutation".to_owned(),
            ));
        }
    }

    let mut seen_tags = BTreeSet::new();
    let mut entries = Vec::with_capacity(dag.receipts.len());
    for r in &dag.receipts {
        let decoded = DecodedReceiptStatusByte::decode(r.status_byte);
        seen_tags.insert(decoded.provenance_tag);
        entries.push(ReceiptAuditEntry {
            tx_id: r.tx_id.clone(),
            label: labels.get(&r.tx_id).copied().unwrap_or("tx").to_owned(),
            execution_rank: r.execution_rank,
            provenance: r.provenance.clone(),
            status_byte_hex: format!("0x{:02x}", r.status_byte),
            decoded,
        });
    }

    Ok(VerifiableReceiptsReport {
        permutation_trials_verified: trials,
        all_five_provenance_tags_covered: seen_tags == BTreeSet::from([0u8, 1, 2, 3, 4]),
        bytes_per_50k_block: 50_000,
        entries,
    })
}

// ============================================================================
// Study 4: Plugin Fee / Priority-Tax Alignment
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityTaxRegimeRow {
    pub regime_name: String,
    pub victim_fee_per_gas_gwei: u128,
    /// Minimum sum of per-gas priority fees (`fee(c) + fee(y) + fee(h)`) required for the
    /// attacker's 3-tx Figure-6 bundle to front-run the `100 gwei/gas` victim.
    pub min_attacker_sum_fee_per_gas_gwei: u128,
    /// Total priority tip paid across the 3-tx bundle (`150,000` exec gas/tx) in gwei.
    pub attacker_total_priority_tip_gwei: u128,
    /// Intrinsic declaration surcharge gas across the 3 multi-app attacker txs (`m = 2` apps each).
    pub attacker_declaration_surcharge_gas: u64,
    /// True if a `0 gwei` single-opinion retail `CANCEL` still beats the `100 gwei` victim order.
    pub zero_fee_retail_cancel_preserved: bool,
    /// True if a `0 gwei` `S`-set whitelisted multi-app oracle keeper still beats the `100 gwei` victim.
    pub zero_fee_whitelisted_keeper_preserved: bool,
    /// True if the Figure-6 attack costs STRICTLY MORE than outbidding the victim honestly (`> 100 gwei/gas`).
    pub frontrun_strictly_unprofitable_vs_honest_bid: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityTaxReport {
    pub victim_exec_gas: u64,
    pub victim_fee_per_gas_gwei: u128,
    pub recommended_floor_gwei: u128,
    pub rows: Vec<PriorityTaxRegimeRow>,
}

/// Computes quadratic multi-app declaration intrinsic gas surcharge:
/// `G_decl(m) = 2,400 * m + 3,200 * m * (m - 1)` for `m` declared opinionated applications
/// (`2,400` gas for `m = 1` single-opinion; `11,200` gas for `m = 2`; `48,000` gas for `m = 4`).
pub const fn declaration_intrinsic_gas(declared_apps: u64) -> u64 {
    if declared_apps == 0 {
        return 0;
    }
    2_400 * declared_apps + 3_200 * declared_apps * (declared_apps - 1)
}

/// Quantifies the exact priority-fee and intrinsic-gas cost required to mount a MIP 605 Figure-6
/// front-running cycle against a `100 gwei/gas` victim under Baseline MIP 605 vs. BAM-inspired
/// `MultiOpinionFeeFloor` (`F_floor = 35 gwei/gas`) and quadratic multi-app declaration gas.
pub fn simulate_priority_tax_alignment() -> ApesResult<PriorityTaxReport> {
    const VICTIM_FEE: u128 = 100;
    const EXEC_GAS_PER_TX: u64 = 150_000;
    const FLOOR_GWEI: u128 = 35;

    let market_m = AppId::from_u64(0x1000);
    let helper_z1 = AppId::from_u64(0x2001);
    let helper_z2 = AppId::from_u64(0x2002);
    let trusted_keeper = SenderId::from_u64(0x7777);

    let mut reg = PreferenceRegistry::new();
    reg.register(AppPreferences::new(
        market_m.clone(),
        1_000,
        vec![
            // Whitelisted `S`-set keeper clause (`SenderFilter::AllowList`) is exempt from `MultiOpinionFeeFloor`.
            ScoringClause {
                matcher: MethodMatcher::Exact(selectors::ORACLE_UPDATE),
                sender_filter: SenderFilter::AllowList(BTreeSet::from([trusted_keeper.clone()])),
                scope_filter: apes_core::ScopeFilter::Any,
                coeff_a: 0,
                coeff_b: 1_000,
            },
            ScoringClause::linear(MethodMatcher::Exact(selectors::CANCEL), 0, 100),
            ScoringClause::linear(MethodMatcher::Exact(selectors::ORDER), 0, 0),
        ],
    ))?;
    reg.register(AppPreferences::new(
        helper_z1.clone(),
        1_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;
    reg.register(AppPreferences::new(
        helper_z2.clone(),
        1_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;

    let build_fig6_batch = |fee_c: u128, fee_y: u128, fee_h: u128| -> Vec<SequencedTx> {
        vec![
            // Victim `x` (`tx_index = 0`, fee = 100)
            SequencedTx {
                tx_id: TxId::from_u64(1),
                tx_index: 0,
                sender: SenderId::from_u64(0x1111),
                nonce: None,
                priority_fee: PriorityFee(VICTIM_FEE),
                interactions: InteractionDeclaration::Declared(vec![AppInteraction {
                    app_id: market_m.clone(),
                    methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                }]),
                guardrail: DemotionGuardrail::default(),
            },
            // Attacker phantom cancel `c` (`tx_index = 3`, lowest Default Order in `{c, y, h}`)
            SequencedTx {
                tx_id: TxId::from_u64(4),
                tx_index: 3,
                sender: SenderId::from_u64(0xdead),
                nonce: None,
                priority_fee: PriorityFee(fee_c),
                interactions: InteractionDeclaration::Declared(vec![
                    AppInteraction {
                        app_id: market_m.clone(),
                        methods: vec![DeclaredMethod::new(selectors::CANCEL, 0)],
                    },
                    AppInteraction {
                        app_id: helper_z1.clone(),
                        methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                    },
                ]),
                guardrail: DemotionGuardrail::default(),
            },
            // Attacker front-run order `y` (`tx_index = 1`)
            SequencedTx {
                tx_id: TxId::from_u64(2),
                tx_index: 1,
                sender: SenderId::from_u64(0xdead),
                nonce: None,
                priority_fee: PriorityFee(fee_y),
                interactions: InteractionDeclaration::Declared(vec![
                    AppInteraction {
                        app_id: market_m.clone(),
                        methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                    },
                    AppInteraction {
                        app_id: helper_z2.clone(),
                        methods: vec![DeclaredMethod::new(selectors::ORDER, 100)],
                    },
                ]),
                guardrail: DemotionGuardrail::default(),
            },
            // Attacker bridge `h` (`tx_index = 2`)
            SequencedTx {
                tx_id: TxId::from_u64(3),
                tx_index: 2,
                sender: SenderId::from_u64(0xdead),
                nonce: None,
                priority_fee: PriorityFee(fee_h),
                interactions: InteractionDeclaration::Declared(vec![
                    AppInteraction {
                        app_id: helper_z1.clone(),
                        methods: vec![DeclaredMethod::new(selectors::ORDER, 100)],
                    },
                    AppInteraction {
                        app_id: helper_z2.clone(),
                        methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                    },
                ]),
                guardrail: DemotionGuardrail::default(),
            },
        ]
    };

    let check_legitimate_exemptions = |cfg: &EngineConfig| -> ApesResult<(bool, bool)> {
        // 1. 0-gwei single-opinion retail CANCEL vs 100-gwei victim ORDER:
        let retail_batch = vec![
            SequencedTx {
                tx_id: TxId::from_u64(1),
                tx_index: 0,
                sender: SenderId::from_u64(0x1111),
                nonce: None,
                priority_fee: PriorityFee(VICTIM_FEE),
                interactions: InteractionDeclaration::Declared(vec![AppInteraction {
                    app_id: market_m.clone(),
                    methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                }]),
                guardrail: DemotionGuardrail::default(),
            },
            SequencedTx {
                tx_id: TxId::from_u64(2),
                tx_index: 1,
                sender: SenderId::from_u64(0x2222),
                nonce: None,
                priority_fee: PriorityFee(0),
                interactions: InteractionDeclaration::Declared(vec![AppInteraction {
                    app_id: market_m.clone(),
                    methods: vec![DeclaredMethod::new(selectors::CANCEL, 0)],
                }]),
                guardrail: DemotionGuardrail::default(),
            },
        ];
        let retail_dag = resolve(&reg, &retail_batch, cfg)?;
        retail_dag.check_invariants()?;
        let retail_ok = retail_dag.execution_order.first() == Some(&TxId::from_u64(2));

        // 2. 0-gwei `S`-set whitelisted multi-app keeper (`M` + `Z1`) vs 100-gwei victim ORDER:
        let keeper_batch = vec![
            retail_batch[0].clone(),
            SequencedTx {
                tx_id: TxId::from_u64(3),
                tx_index: 1,
                sender: trusted_keeper.clone(),
                nonce: None,
                priority_fee: PriorityFee(0),
                interactions: InteractionDeclaration::Declared(vec![
                    AppInteraction {
                        app_id: market_m.clone(),
                        methods: vec![DeclaredMethod::new(selectors::ORACLE_UPDATE, 0)],
                    },
                    AppInteraction {
                        app_id: helper_z1.clone(),
                        methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                    },
                ]),
                guardrail: DemotionGuardrail::default(),
            },
        ];
        let keeper_dag = resolve(&reg, &keeper_batch, cfg)?;
        keeper_dag.check_invariants()?;
        let keeper_ok = keeper_dag.execution_order.first() == Some(&TxId::from_u64(3));
        Ok((retail_ok, keeper_ok))
    };

    // Exact minimum integer `(fee_c, fee_y, fee_h)` search verified directly through `resolve`:
    // Under Baseline MIP 605, even `(0, 0, 0)` with `tx_index(y)=1 < tx_index(h)=2 < tx_index(c)=3`
    // demotes `c` (`tx_index = 3` is lowest in Default Order!) — wait: if `fee(y) == 0 < 100`, once
    // `y -> c -> x` holds, `y` STILL front-runs `x` at `(0, 1, 1)` or even `(0, 0, 0)`! Let's test
    // `f = 0..=40` directly against `resolve` so the reported minimum fee is 100% solver-verified!
    let find_min_uniform_floor_fee = |cfg: &EngineConfig| -> ApesResult<u128> {
        for f in 0u128..=60 {
            // Try `(f, f, f)` (using `tx_index` tie-break so `c` is lowest in Default Order) and `(f, f+1, f+1)`.
            for (fc, fy, fh) in [(f, f, f), (f, f + 1, f + 1)] {
                let dag = resolve(&reg, &build_fig6_batch(fc, fy, fh), cfg)?;
                dag.check_invariants()?;
                let pos_y = dag
                    .execution_order
                    .iter()
                    .position(|id| id == &TxId::from_u64(2));
                let pos_x = dag
                    .execution_order
                    .iter()
                    .position(|id| id == &TxId::from_u64(1));
                if pos_y < pos_x {
                    return Ok(fc + fy + fh);
                }
            }
        }
        Ok(u128::MAX)
    };

    let baseline_cfg = EngineConfig::default();
    let floor_cfg = EngineConfig {
        multi_opinion_fee_floor: Some(MultiOpinionFeeFloor {
            score_cap: Score(0),
            min_priority_fee: PriorityFee(FLOOR_GWEI),
        }),
        ..EngineConfig::default()
    };

    let base_min_sum = find_min_uniform_floor_fee(&baseline_cfg)?;
    let (base_retail, base_keeper) = check_legitimate_exemptions(&baseline_cfg)?;

    let floor_min_sum = find_min_uniform_floor_fee(&floor_cfg)?;
    let (floor_retail, floor_keeper) = check_legitimate_exemptions(&floor_cfg)?;

    let surcharge_3_two_app_txs = 3 * declaration_intrinsic_gas(2);

    let rows = vec![
        PriorityTaxRegimeRow {
            regime_name: "Baseline MIP 605 (no fee floor, flat gas)".to_owned(),
            victim_fee_per_gas_gwei: VICTIM_FEE,
            min_attacker_sum_fee_per_gas_gwei: base_min_sum,
            attacker_total_priority_tip_gwei: base_min_sum * u128::from(EXEC_GAS_PER_TX),
            attacker_declaration_surcharge_gas: 0,
            zero_fee_retail_cancel_preserved: base_retail,
            zero_fee_whitelisted_keeper_preserved: base_keeper,
            frontrun_strictly_unprofitable_vs_honest_bid: base_min_sum > VICTIM_FEE,
        },
        PriorityTaxRegimeRow {
            regime_name: format!("MultiOpinionFeeFloor (F_floor = {FLOOR_GWEI} gwei/gas)"),
            victim_fee_per_gas_gwei: VICTIM_FEE,
            min_attacker_sum_fee_per_gas_gwei: floor_min_sum,
            attacker_total_priority_tip_gwei: floor_min_sum * u128::from(EXEC_GAS_PER_TX),
            attacker_declaration_surcharge_gas: 0,
            zero_fee_retail_cancel_preserved: floor_retail,
            zero_fee_whitelisted_keeper_preserved: floor_keeper,
            frontrun_strictly_unprofitable_vs_honest_bid: floor_min_sum > VICTIM_FEE,
        },
        PriorityTaxRegimeRow {
            regime_name: format!(
                "MultiOpinionFeeFloor ({FLOOR_GWEI} gwei) + Quadratic Decl Gas G_decl(m)"
            ),
            victim_fee_per_gas_gwei: VICTIM_FEE,
            min_attacker_sum_fee_per_gas_gwei: floor_min_sum,
            attacker_total_priority_tip_gwei: floor_min_sum
                * u128::from(EXEC_GAS_PER_TX + declaration_intrinsic_gas(2)),
            attacker_declaration_surcharge_gas: surcharge_3_two_app_txs,
            zero_fee_retail_cancel_preserved: floor_retail,
            zero_fee_whitelisted_keeper_preserved: floor_keeper,
            frontrun_strictly_unprofitable_vs_honest_bid: floor_min_sum > VICTIM_FEE,
        },
    ];

    Ok(PriorityTaxReport {
        victim_exec_gas: EXEC_GAS_PER_TX,
        victim_fee_per_gas_gwei: VICTIM_FEE,
        recommended_floor_gwei: FLOOR_GWEI,
        rows,
    })
}

// ============================================================================
// Combined BAM -> APES Report
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BamStudyReport {
    pub subslot_ttl: SubSlotTtlReport,
    pub cadence_censorship: CadenceCensorshipReport,
    pub verifiable_receipts: VerifiableReceiptsReport,
    pub priority_tax: PriorityTaxReport,
}

/// Runs all four Jito BAM -> Monad APES / Cadence MCP quantitative simulation studies.
pub fn run_all_bam_studies() -> ApesResult<BamStudyReport> {
    Ok(BamStudyReport {
        subslot_ttl: simulate_subslot_ttl()?,
        cadence_censorship: simulate_cadence_censorship_tax()?,
        verifiable_receipts: simulate_verifiable_receipts()?,
        priority_tax: simulate_priority_tax_alignment()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_bam_studies_execute_deterministically_and_verify_claims() -> ApesResult<()> {
        let report = run_all_bam_studies()?;

        // 1. Sub-Slot TTL:
        //    - Baseline (no TTL): 100/100 degraded fills
        //    - `abort_on_demotion` alone: catches 50/100 multi-app router cycles, misses 50/100 Figure-6 victims
        //    - `max_rank_slippage = Some(1)` + `abort_on_demotion`: 0 degraded fills, 100 clean TTL aborts
        //    - `AsymmetricCycleBlame` + TTL: 50 optimal Figure-6 fills + 50 clean multi-app cycle aborts, 0 degraded!
        assert_eq!(report.subslot_ttl.rows[0].degraded_toxic_fills, 100);
        assert_eq!(report.subslot_ttl.rows[1].degraded_toxic_fills, 50);
        assert_eq!(report.subslot_ttl.rows[2].degraded_toxic_fills, 0);
        assert_eq!(report.subslot_ttl.rows[2].clean_ttl_aborts, 100);
        assert_eq!(report.subslot_ttl.rows[3].degraded_toxic_fills, 0);
        assert_eq!(report.subslot_ttl.rows[3].protected_optimal_fills, 50);
        assert_eq!(report.subslot_ttl.rows[3].clean_ttl_aborts, 50);

        // 2. Cadence MCP Censorship-Resistance Tax:
        //    At q = 25% (`2500` bps), increasing fanout from k = 1 to k = 5 collapses snipe rate
        //    while deduplicated gas overhead stays bounded (`<= 45_000 + 4 * 4_000 = 61_000`).
        let q25_k1 = report
            .cadence_censorship
            .rows
            .iter()
            .find(|r| r.collusion_prob_bps == 2_500 && r.fanout_k == 1);
        let q25_k5 = report
            .cadence_censorship
            .rows
            .iter()
            .find(|r| r.collusion_prob_bps == 2_500 && r.fanout_k == 5);
        assert!(q25_k1.is_some_and(|r1| q25_k5.is_some_and(|r5| {
            r1.snipe_rate_bps > 2_000
                && r5.snipe_rate_bps < 100
                && r5.avg_gas_dedup_refunded <= 61_000
                && r5.avg_gas_unrefunded > 2 * r5.avg_gas_dedup_refunded
        })));

        // 3. Verifiable Receipts: all 5 provenance tags covered and permutation-invariant.
        assert!(report.verifiable_receipts.all_five_provenance_tags_covered);
        assert_eq!(report.verifiable_receipts.entries.len(), 7);

        // 4. Priority-Tax Alignment:
        //    - Baseline MIP 605 lets Figure-6 succeed at `0 gwei/gas` total priority fee!
        //    - `MultiOpinionFeeFloor(35)` forces `>= 105 gwei/gas` (`3 * 35 > 100` victim fee),
        //      making Figure-6 strictly unprofitable vs. honest outbidding while preserving
        //      0-gwei retail cancels and 0-gwei `S`-set whitelisted keepers!
        assert_eq!(
            report.priority_tax.rows[0].min_attacker_sum_fee_per_gas_gwei,
            0
        );
        assert!(!report.priority_tax.rows[0].frontrun_strictly_unprofitable_vs_honest_bid);
        assert_eq!(
            report.priority_tax.rows[1].min_attacker_sum_fee_per_gas_gwei,
            105
        );
        assert!(report.priority_tax.rows[1].zero_fee_retail_cancel_preserved);
        assert!(report.priority_tax.rows[1].zero_fee_whitelisted_keeper_preserved);
        assert!(report.priority_tax.rows[1].frontrun_strictly_unprofitable_vs_honest_bid);
        assert_eq!(
            report.priority_tax.rows[2].attacker_declaration_surcharge_gas,
            33_600
        );

        Ok(())
    }
}
