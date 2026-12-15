//! Synthetic and replayable multi-app APES workloads.
//!
//! Includes a PropAMM oracle-before-swap workload and the MIP 605 Figure 6 (`M` / `Z1`–`Z2`)
//! helper-contract cycle front-running scenario.

use apes_core::{
    ApesResult, AppId, AppInteraction, AppPreferences, DeclaredMethod, DemotionGuardrail,
    EngineConfig, InteractionDeclaration, MethodId, MethodMatcher, PreferenceRegistry, PriorityFee,
    ResolvedDag, ScoringClause, SenderId, SequencedTx, TxId,
};
use serde::{Deserialize, Serialize};

pub mod attacks;
pub mod bam_lessons;

pub use attacks::{
    AttackPocSummary, poc1_scope_flip_and_sender_set_split, poc2_short_calldata_catchall_evasion,
    poc3_int128_intermediate_overflow_and_min_clamping,
    poc4_nonce_collateral_demotion_and_amplification, poc5_state_dependent_branch_revert_griefing,
    run_all_attack_pocs,
};
pub use bam_lessons::{
    BamStudyReport, CadenceCensorshipReport, CadenceFanoutRow, PriorityTaxRegimeRow,
    PriorityTaxReport, ReceiptAuditEntry, SubSlotTtlPolicyRow, SubSlotTtlReport,
    VerifiableReceiptsReport, declaration_intrinsic_gas, run_all_bam_studies,
    simulate_cadence_censorship_tax, simulate_priority_tax_alignment, simulate_subslot_ttl,
    simulate_verifiable_receipts,
};

/// A self-contained sequencing input: registered app preferences plus a batch of transactions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scenario {
    pub name: String,
    pub registry: PreferenceRegistry,
    pub transactions: Vec<SequencedTx>,
}

impl Scenario {
    /// Validates every transaction and rejects duplicate ids or duplicate `(sender, nonce)`.
    pub fn validate(&self) -> ApesResult<()> {
        apes_core::tx::validate_batch(&self.transactions)
    }

    /// Resolves this scenario into an acyclic `ResolvedDag` under `config`.
    pub fn resolve(&self, config: &EngineConfig) -> ApesResult<ResolvedDag> {
        apes_core::resolve(&self.registry, &self.transactions, config)
    }
}

/// Method selectors used by the built-in examples.
pub mod selectors {
    use apes_core::MethodId;

    pub const ORACLE_UPDATE: MethodId = MethodId::from_u32(0x0000_0001);
    pub const SWAP: MethodId = MethodId::from_u32(0x0000_0002);
    pub const CANCEL: MethodId = MethodId::from_u32(0x0000_0003);
    pub const ORDER: MethodId = MethodId::from_u32(0x0000_0004);
}

/// One PropAMM with a keeper-agnostic oracle-update-before-swap preference, an oracle
/// update, and a swap.
pub fn propamm_example() -> ApesResult<Scenario> {
    let amm = AppId::from_u64(0xa111);
    let mut registry = PreferenceRegistry::new();
    registry.register(AppPreferences::new(
        amm.clone(),
        10_000,
        vec![
            ScoringClause::linear(MethodMatcher::Exact(selectors::ORACLE_UPDATE), 0, 1_000_000),
            ScoringClause::linear(MethodMatcher::Exact(selectors::SWAP), 1, 0),
        ],
    ))?;

    let declare = |method: MethodId, v: u64| {
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: amm.clone(),
            methods: vec![DeclaredMethod::new(method, v)],
        }])
    };

    let transactions = vec![
        SequencedTx {
            tx_id: TxId::from_u64(1),
            tx_index: 0,
            sender: SenderId::from_u64(0xbeef),
            nonce: None,
            priority_fee: PriorityFee(50),
            interactions: declare(selectors::SWAP, 30),
            guardrail: DemotionGuardrail::default(),
        },
        SequencedTx {
            tx_id: TxId::from_u64(2),
            tx_index: 1,
            sender: SenderId::from_u64(0x0aac1e),
            nonce: None,
            priority_fee: PriorityFee(1),
            interactions: declare(selectors::ORACLE_UPDATE, 0),
            guardrail: DemotionGuardrail::default(),
        },
    ];

    Ok(Scenario {
        name: "propamm-oracle-before-swap".to_owned(),
        registry,
        transactions,
    })
}

/// MIP 605 Figure 6 (`M` / `Z1`–`Z2`) cheap front-running attack through a helper cycle:
/// - Target market `M` ranks `CANCEL` (100) above `ORDER` (0).
/// - Victim `x` submits a single-opinion `ORDER` on `M` with high priority fee `100`.
/// - Attacker deploys helper contracts `Z1`, `Z2` and injects phantom cancel `c` (fee `0`),
///   front-running order `y` (fee `2`), and helper bridge `h` (fee `2`) forming cycle `c -> y -> h -> c`.
pub fn mip605_figure6_helper_cycle() -> ApesResult<Scenario> {
    let market_m = AppId::from_u64(0x1000);
    let helper_z1 = AppId::from_u64(0x2001);
    let helper_z2 = AppId::from_u64(0x2002);

    let mut registry = PreferenceRegistry::new();
    registry.register(AppPreferences::new(
        market_m.clone(),
        1_000,
        vec![
            ScoringClause::linear(MethodMatcher::Exact(selectors::CANCEL), 0, 100),
            ScoringClause::linear(MethodMatcher::Exact(selectors::ORDER), 0, 0),
        ],
    ))?;
    registry.register(AppPreferences::new(
        helper_z1.clone(),
        1_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;
    registry.register(AppPreferences::new(
        helper_z2.clone(),
        1_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;

    let transactions = vec![
        // Victim x: single-opinion ORDER on M, high fee = 100.
        SequencedTx {
            tx_id: TxId::from_u64(1),
            tx_index: 0,
            sender: SenderId::from_u64(0x1111),
            nonce: None,
            priority_fee: PriorityFee(100),
            interactions: InteractionDeclaration::Declared(vec![AppInteraction {
                app_id: market_m.clone(),
                methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
            }]),
            guardrail: DemotionGuardrail::default(),
        },
        // Attacker phantom cancel c: CANCEL on M (score 100) + Z1 (score 0), fee = 0.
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
        // Attacker front-run order y: ORDER on M (score 0) + Z2 (score 100), fee = 2.
        SequencedTx {
            tx_id: TxId::from_u64(3),
            tx_index: 2,
            sender: SenderId::from_u64(0xdead),
            nonce: None,
            priority_fee: PriorityFee(2),
            interactions: InteractionDeclaration::Declared(vec![
                AppInteraction {
                    app_id: market_m,
                    methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                },
                AppInteraction {
                    app_id: helper_z2.clone(),
                    methods: vec![DeclaredMethod::new(selectors::ORDER, 100)],
                },
            ]),
            guardrail: DemotionGuardrail::default(),
        },
        // Attacker helper bridge h: Z1 (score 100) + Z2 (score 0), fee = 2.
        SequencedTx {
            tx_id: TxId::from_u64(4),
            tx_index: 3,
            sender: SenderId::from_u64(0xdead),
            nonce: None,
            priority_fee: PriorityFee(2),
            interactions: InteractionDeclaration::Declared(vec![
                AppInteraction {
                    app_id: helper_z1,
                    methods: vec![DeclaredMethod::new(selectors::ORDER, 100)],
                },
                AppInteraction {
                    app_id: helper_z2,
                    methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
                },
            ]),
            guardrail: DemotionGuardrail::default(),
        },
    ];

    Ok(Scenario {
        name: "mip605-figure6-helper-cycle".to_owned(),
        registry,
        transactions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use apes_core::{CycleResolutionPolicy, OrderingReason, Score};

    #[test]
    fn propamm_example_resolves_oracle_before_swap() -> anyhow::Result<()> {
        let s = propamm_example()?;
        s.validate()?;
        let amm = AppId::from_u64(0xa111);
        let swap = s.registry.score_tx(&s.transactions[0], true)?;
        let oracle = s.registry.score_tx(&s.transactions[1], true)?;
        assert_eq!(swap.get(&amm), Some(&Score(30)));
        assert_eq!(oracle.get(&amm), Some(&Score(1_000_000)));

        let dag = s.resolve(&EngineConfig::default())?;
        dag.check_invariants()?;
        assert_eq!(
            dag.execution_order,
            vec![TxId::from_u64(2), TxId::from_u64(1)]
        );
        assert_eq!(dag.receipts[0].reason, OrderingReason::Unanimous);
        Ok(())
    }

    #[test]
    fn figure6_helper_cycle_front_runs_under_baseline_and_fails_under_asymmetric_blame()
    -> anyhow::Result<()> {
        let s = mip605_figure6_helper_cycle()?;
        let baseline = s.resolve(&EngineConfig::default())?;
        baseline.check_invariants()?;
        let pos = |dag: &ResolvedDag, id: u64| {
            dag.execution_order
                .iter()
                .position(|t| t == &TxId::from_u64(id))
        };
        assert!(pos(&baseline, 3) < pos(&baseline, 1)); // attacker y front-runs victim x

        let defended = s.resolve(&EngineConfig {
            cycle_policy: CycleResolutionPolicy::AsymmetricCycleBlame,
            partition_lanes: true,
            ..EngineConfig::default()
        })?;
        defended.check_invariants()?;
        assert!(pos(&defended, 1) < pos(&defended, 3)); // victim x beats attacker y
        Ok(())
    }
}
