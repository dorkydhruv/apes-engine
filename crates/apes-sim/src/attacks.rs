//! Reproducible proof-of-concept simulations and mitigation verifiers for five novel
//! APES (MIP 605) attack surfaces:
//! 1. Scope-flipping (`single* -> multi*`) via dummy opinionated touch & `S`-set EOA splitting.
//! 2. Catch-all (`AllOtherSelectors`) evasion via `< 4`-byte calldata (`receive` / `fallback`).
//! 3. `int128` intermediate multiplication overflow / saturation collapse & `min` spread clamping.
//! 4. Nonce-chain collateral demotion of pure single-opinion cancels & multi-edge amplification.
//! 5. Pre-execution static declaration vs. dynamic execution branch frame-revert griefing.

use std::collections::BTreeSet;

use apes_core::{
    ApesResult, AppId, AppInteraction, AppPreferences, CycleResolutionPolicy, DeclaredMethod,
    DemotionGuardrail, EngineConfig, ExecutionFrame, FrameCheckOutcome, InteractionDeclaration,
    LinearScore128, MethodMatcher, Mip605Clause, OrderingReason, PreferenceRegistry, PriorityFee,
    SHORT_CALLDATA_SENTINEL, Score, ScoreParam, ScoringClause, SenderId, SequencedTx,
    ShortCalldataPolicy, TxId, check_execution_frame, resolve,
};
use serde::{Deserialize, Serialize};

use crate::selectors;

/// Structured summary of one reproducible APES attack / edge-case PoC and its verified fix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPocSummary {
    pub id: &'static str,
    pub title: &'static str,
    pub mip_sections: &'static str,
    pub exploit_reproduced: bool,
    pub mitigation_verified: bool,
    pub vulnerable_trace: String,
    pub mitigated_trace: String,
}

fn app(n: u64) -> AppId {
    AppId::from_u64(n)
}

fn tx_with(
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

fn rank_of(order: &[TxId], id: u64) -> Option<usize> {
    order.iter().position(|t| t == &TxId::from_u64(id))
}

/// Attack 1: Scope-flipping (`singleOutOfSet -> multiOutOfSet`) via a self-deployed dummy
/// opinionated contract `Z` (never called at runtime) plus `S`-set keeper two-EOA splitting.
pub fn poc1_scope_flip_and_sender_set_split() -> ApesResult<AttackPocSummary> {
    let dex_a = app(0xA001);
    let dummy_z = app(0xDEAD);

    // DEX `A` penalizes wide slippage `v` on single-app swaps (`-10*v + 1_000`), while
    // leaving `multiOutOfSet` at a flat composable-router score `950`.
    let clause = Mip605Clause {
        matcher: MethodMatcher::Exact(selectors::SWAP),
        sender_set: BTreeSet::new(),
        single_in_set: LinearScore128::new(-10, 1_000),
        single_out_of_set: LinearScore128::new(-10, 1_000),
        multi_in_set: LinearScore128::constant(950),
        multi_out_of_set: LinearScore128::constant(950),
    };
    clause.validate_mip605_register(100)?;
    let hazard_detected = clause.has_scope_spoofing_hazard(100)?;

    let mut reg = PreferenceRegistry::new();
    reg.register(AppPreferences::new(
        dex_a.clone(),
        100,
        clause.into_scoring_clauses(),
    ))?;
    reg.register(AppPreferences::new(
        dummy_z.clone(),
        10,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 0, 0)],
    ))?;

    // Honest user: tight slippage `v = 20` => `singleOutOfSet` = 800, high fee = 100 gwei.
    let honest = tx_with(
        1,
        0,
        0x1111,
        None,
        100,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: dex_a.clone(),
            methods: vec![DeclaredMethod::new(selectors::SWAP, 20)],
        }]),
    );
    // Attacker: poor parameter `v = 90` (would score 100 < 800 as single-opinion!), fee = 1 gwei,
    // appends `(dummy_z, [SWAP])` to flip scope to `MultiOpinion` => scores 950 > 800!
    let attacker = tx_with(
        2,
        1,
        0x2222,
        None,
        1,
        InteractionDeclaration::Declared(vec![
            AppInteraction {
                app_id: dex_a.clone(),
                methods: vec![DeclaredMethod::new(selectors::SWAP, 90)],
            },
            AppInteraction {
                app_id: dummy_z.clone(),
                methods: vec![DeclaredMethod::new(selectors::SWAP, 0)],
            },
        ]),
    );

    let dag = resolve(
        &reg,
        &[honest.clone(), attacker.clone()],
        &EngineConfig::default(),
    )?;
    dag.check_invariants()?;
    let scope_flip_frontran = rank_of(&dag.execution_order, 2) < rank_of(&dag.execution_order, 1);

    // Part B: `S`-set keeper splitting (`multiInSet = 0` bypassed via 2 EOAs in same block).
    let keeper = SenderId::from_u64(0xCAFE);
    let prop_amm = app(0xB001);
    let keeper_clause = Mip605Clause {
        matcher: MethodMatcher::Exact(selectors::ORACLE_UPDATE),
        sender_set: BTreeSet::from([keeper]),
        single_in_set: LinearScore128::constant(1_000_000),
        single_out_of_set: LinearScore128::constant(0),
        multi_in_set: LinearScore128::constant(0),
        multi_out_of_set: LinearScore128::constant(0),
    };
    let mut keeper_reg = PreferenceRegistry::new();
    let mut clauses = keeper_clause.into_scoring_clauses();
    clauses.push(ScoringClause::linear(
        MethodMatcher::Exact(selectors::SWAP),
        0,
        10,
    ));
    keeper_reg.register(AppPreferences::new(prop_amm.clone(), 100, clauses))?;

    let tx_retail = tx_with(
        10,
        0,
        0x3333,
        None,
        50,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: prop_amm.clone(),
            methods: vec![DeclaredMethod::new(selectors::SWAP, 0)],
        }]),
    );
    let tx_keeper_update = tx_with(
        11,
        1,
        0xCAFE,
        None,
        1,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: prop_amm.clone(),
            methods: vec![DeclaredMethod::new(selectors::ORACLE_UPDATE, 0)],
        }]),
    );
    let tx_accomplice_backrun = tx_with(
        12,
        2,
        0xBEEF,
        None,
        51,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: prop_amm,
            methods: vec![DeclaredMethod::new(selectors::SWAP, 0)],
        }]),
    );
    let split_dag = resolve(
        &keeper_reg,
        &[tx_retail, tx_keeper_update, tx_accomplice_backrun],
        &EngineConfig::default(),
    )?;
    let split_succeeded = split_dag.execution_order
        == vec![TxId::from_u64(11), TxId::from_u64(12), TxId::from_u64(10)];

    // Mitigated DEX `A`: clamp `multiOutOfSet <= min_v singleOutOfSet(v) = 0`.
    let safe_clause = Mip605Clause {
        matcher: MethodMatcher::Exact(selectors::SWAP),
        sender_set: BTreeSet::new(),
        single_in_set: LinearScore128::new(-10, 1_000),
        single_out_of_set: LinearScore128::new(-10, 1_000),
        multi_in_set: LinearScore128::constant(0),
        multi_out_of_set: LinearScore128::constant(0),
    };
    assert!(!safe_clause.has_scope_spoofing_hazard(100)?);
    let mut safe_reg = PreferenceRegistry::new();
    safe_reg.register(AppPreferences::new(
        dex_a,
        100,
        safe_clause.into_scoring_clauses(),
    ))?;
    safe_reg.register(AppPreferences::new(
        dummy_z,
        10,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 0, 0)],
    ))?;
    let safe_dag = resolve(&safe_reg, &[honest, attacker], &EngineConfig::default())?;
    let mitigation_ok = hazard_detected
        && rank_of(&safe_dag.execution_order, 1) < rank_of(&safe_dag.execution_order, 2);

    Ok(AttackPocSummary {
        id: "APES-01",
        title: "Dummy-App Single->Multi Scope Flip & S-Set Two-EOA Keeper Split",
        mip_sections: "MIP 605 §§3.1, 3.2 (Clause single*/multi* & sender set S)",
        exploit_reproduced: scope_flip_frontran && split_succeeded,
        mitigation_verified: mitigation_ok,
        vulnerable_trace:
            "Attacker (v=90, 1 gwei) appends uncalled dummy app Z to flip singleOutOfSet(100) -> multiOutOfSet(950), front-running honest (v=20, score 800, 100 gwei); keeper split orders [keeper_update, accomplice_swap, retail_swap]"
                .to_owned(),
        mitigated_trace:
            "O(1) endpoint convexity check `has_scope_spoofing_hazard` flags `multi*(100) > single*(100)` at registration; enforcing `multi* <= single*` restores [honest, attacker]"
                .to_owned(),
    })
}

/// Attack 2: Catch-all (`AllOtherSelectors`) & `U_A(t) = min { ... }` evasion via `< 4`-byte
/// `receive()` / compact `fallback()` calldata frames under MIP 605 §3.4.1 / §3.4.2.
pub fn poc2_short_calldata_catchall_evasion() -> ApesResult<AttackPocSummary> {
    let vault_amm = app(0xA002);
    let mut reg = PreferenceRegistry::new();
    reg.register(AppPreferences::new(
        vault_amm.clone(),
        1_000,
        vec![
            ScoringClause::linear(MethodMatcher::Exact(selectors::CANCEL), 0, 1_000_000),
            // Catch-all (`AllOtherSelectors`): intended to score every other call at `0`.
            ScoringClause::linear(MethodMatcher::AnyMethod, 0, 0),
        ],
    ))?;

    // Victim honestly declares 4-byte `SWAP` => scored `0` by `AllOtherSelectors`, fee = 100 gwei.
    let victim = tx_with(
        1,
        0,
        0x1111,
        None,
        100,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: vault_amm.clone(),
            methods: vec![DeclaredMethod::new(selectors::SWAP, 0)],
        }]),
    );
    // Attacker interacts with a native-MON vault/wrapper that exposes `receive() external payable`
    // (0-byte calldata) alongside a high-priority 4-byte `CANCEL` method (+1,000,000).
    // Even when the attacker ACTUALLY EXECUTES the declared 4-byte `CANCEL` frame first and then
    // executes a 0-byte `receive()` deposit/mint frame in the same transaction, §3.4.1 treats
    // `< 4`-byte frames as having "no method", bypassing `AllOtherSelectors` and keeping `min = +1,000,000`.
    let attacker = tx_with(
        2,
        1,
        0x2222,
        None,
        1,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: vault_amm.clone(),
            methods: vec![DeclaredMethod::new(selectors::CANCEL, 0)],
        }]),
    );

    let dag = resolve(
        &reg,
        &[victim.clone(), attacker.clone()],
        &EngineConfig::default(),
    )?;
    let front_ran = rank_of(&dag.execution_order, 2) < rank_of(&dag.execution_order, 1);

    // Multi-frame execution: Frame 1 invokes declared 4-byte `CANCEL`; Frame 2 invokes 0-byte `receive()`.
    let declared_cancel_frame =
        ExecutionFrame::call_selector(vault_amm.clone(), selectors::CANCEL, None);
    let receive_deposit_frame = ExecutionFrame::call_short(vault_amm.clone(), &[]);
    let frame1_outcome = check_execution_frame(
        &reg,
        &attacker,
        &declared_cancel_frame,
        ShortCalldataPolicy::BypassPerMip605,
    );
    let frame2_mip_outcome = check_execution_frame(
        &reg,
        &attacker,
        &receive_deposit_frame,
        ShortCalldataPolicy::BypassPerMip605,
    );
    let exploit_ok = front_ran
        && frame1_outcome == FrameCheckOutcome::AllowedWithDeclaredParam { declared_param: 0 }
        && frame2_mip_outcome == FrameCheckOutcome::AllowedShortCalldataBypass;

    // Mitigation: `EnforceCatchAllOnShortCalldata` reverts undeclared `< 4`-byte frames on catch-all
    // contracts, and declaring `SHORT_CALLDATA_SENTINEL` pulls `U_A(attacker) = min(+1_000_000, 0) = 0`.
    let hardened_outcome = check_execution_frame(
        &reg,
        &attacker,
        &receive_deposit_frame,
        ShortCalldataPolicy::EnforceCatchAllOnShortCalldata,
    );
    let compliant_attacker = tx_with(
        2,
        1,
        0x2222,
        None,
        1,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: vault_amm,
            methods: vec![
                DeclaredMethod::new(selectors::CANCEL, 0),
                DeclaredMethod::new(SHORT_CALLDATA_SENTINEL, 0),
            ],
        }]),
    );
    let fixed_dag = resolve(
        &reg,
        &[victim, compliant_attacker],
        &EngineConfig::default(),
    )?;
    let mitigation_ok = hardened_outcome.is_revert()
        && rank_of(&fixed_dag.execution_order, 1) < rank_of(&fixed_dag.execution_order, 2);

    Ok(AttackPocSummary {
        id: "APES-02",
        title: "Declaration-vs.-Frame Gap on <4-Byte Vault/Wrapper Calldata (receive / fallback)",
        mip_sections: "MIP 605 §§3.2, 3.4.1, 3.4.2",
        exploit_reproduced: exploit_ok,
        mitigation_verified: mitigation_ok,
        vulnerable_trace:
            "Multi-frame tx executes declared 4-byte CANCEL (+1,000,000, 1 gwei) AND a 0-byte receive() vault deposit frame; §3.4.1 classifies <4-byte calldata as 'no method', bypassing AllOtherSelectors (0) and front-running 100-gwei SWAP"
                .to_owned(),
        mitigated_trace:
            "EnforceCatchAllOnShortCalldata routes non-static <4-byte frames on catch-all apps through SHORT_CALLDATA_SENTINEL, clamping min(+1,000,000, 0) = 0 so 100-gwei SWAP executes first"
                .to_owned(),
    })
}

/// Attack 3: `int128` intermediate multiplication overflow (`slope * v` exceeding `__int128`
/// despite passing MIP 605 §3.2's endpoint `register()` check) plus negative-slope `min` clamping.
pub fn poc3_int128_intermediate_overflow_and_min_clamping() -> ApesResult<AttackPocSummary> {
    let auction_app = app(0xA003);
    // `slope = i128::MAX (2^127 - 1)`, `intercept = i128::MIN (-2^127)`, `max_parameter = 2`.
    // Passes MIP 605 §3.2 `register()` check:
    //   v = 0 => -2^127 (fits in int128)
    //   v = 2 => (2^127 - 1)*2 - 2^127 = +2^127 - 2 (fits in int128!)
    // Yet at `v = 2`, intermediate `slope * 2 = 2^128 - 2` overflows signed 128-bit arithmetic!
    let extreme = LinearScore128::new(i128::MAX, i128::MIN);
    extreme.validate_mip605_register(2)?;
    let intermediate_overflow = extreme.has_i128_intermediate_mul_overflow(2);

    let naive_v1 = extreme.evaluate_naive_saturating_i128(ScoreParam(1));
    let naive_v2 = extreme.evaluate_naive_saturating_i128(ScoreParam(2));
    let exact_v1 = extreme.evaluate_checked(ScoreParam(1))?;
    let exact_v2 = extreme.evaluate_checked(ScoreParam(2))?;
    let saturation_collapsed = naive_v1 == Score(-1) && naive_v2 == Score(-1);

    let mut reg = PreferenceRegistry::new();
    reg.register(AppPreferences::new(
        auction_app.clone(),
        2,
        vec![ScoringClause::linear(
            MethodMatcher::AnyMethod,
            extreme.slope,
            extreme.intercept,
        )],
    ))?;

    let tx_v1_high_fee = tx_with(
        1,
        0,
        0x1111,
        None,
        500,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: auction_app.clone(),
            methods: vec![DeclaredMethod::new(selectors::ORDER, 1)],
        }]),
    );
    let tx_v2_low_fee = tx_with(
        2,
        1,
        0x2222,
        None,
        1,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: auction_app,
            methods: vec![DeclaredMethod::new(selectors::ORDER, 2)],
        }]),
    );
    let exact_dag = resolve(
        &reg,
        &[tx_v1_high_fee, tx_v2_low_fee],
        &EngineConfig::default(),
    )?;
    let i256_preserved_order = exact_v2 == Score(i128::MAX - 1)
        && exact_v2 > exact_v1
        && exact_dag.execution_order[0] == TxId::from_u64(2);

    // Part B: Negative-slope liquidation clause (`-100*v + 10_000`) clamped by helper method (`5_000`).
    let lending_app = app(0xB003);
    let mut lend_reg = PreferenceRegistry::new();
    lend_reg.register(AppPreferences::new(
        lending_app.clone(),
        100,
        vec![
            ScoringClause::linear(MethodMatcher::Exact(selectors::ORDER), -100, 10_000),
            ScoringClause::linear(MethodMatcher::Exact(selectors::ORACLE_UPDATE), 0, 5_000),
        ],
    ))?;
    // Tight-spread liquidator (v=10 => 9,000, low fee 5) vs loose-spread liquidator (v=40 => 6,000, high fee 50),
    // both also declaring `ORACLE_UPDATE` (5,000) => `min` clamps BOTH to `5,000 == 5,000`!
    let tight_liq = tx_with(
        10,
        0,
        0x1111,
        None,
        5,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: lending_app.clone(),
            methods: vec![
                DeclaredMethod::new(selectors::ORDER, 10),
                DeclaredMethod::new(selectors::ORACLE_UPDATE, 0),
            ],
        }]),
    );
    let loose_liq = tx_with(
        11,
        1,
        0x2222,
        None,
        50,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: lending_app,
            methods: vec![
                DeclaredMethod::new(selectors::ORDER, 40),
                DeclaredMethod::new(selectors::ORACLE_UPDATE, 0),
            ],
        }]),
    );
    let clamped_dag = resolve(&lend_reg, &[tight_liq, loose_liq], &EngineConfig::default())?;
    let clamped_inverted = clamped_dag.execution_order
        == vec![TxId::from_u64(11), TxId::from_u64(10)]
        && clamped_dag.receipts[0].reason == OrderingReason::FeeTieBreak;

    Ok(AttackPocSummary {
        id: "APES-03",
        title: "int128 Intermediate Multiplication Overflow & Negative-Slope min Clamping",
        mip_sections: "MIP 605 §3.2 (register int128 check & U_A(t) = min)",
        exploit_reproduced: intermediate_overflow && saturation_collapsed && clamped_inverted,
        mitigation_verified: i256_preserved_order,
        vulnerable_trace:
            "(slope=2^127-1, intercept=-2^127, max_param=2) passes register(), yet slope*2 overflows signed __int128 (C++ UB / saturating i128 collapses v=2 and v=1 both to -1); helper method min-clamps v=10 (9000) and v=40 (6000) to 5000 tie"
                .to_owned(),
        mitigated_trace:
            "Exact 256-bit intermediate widening (eval_linear_i256) computes v=2 -> +2^127-2 > -1 without overflow, and `has_i128_intermediate_mul_overflow` flags unsafe clauses at register()"
                .to_owned(),
    })
}

/// Attack 4: Zero-helper nonce-chain collateral demotion of a pure single-opinion CLOB `CANCEL`
/// (`D = {d} U (nonce_successors(d) ∩ Y)`), plus multi-edge cycle demotion amplification.
pub fn poc4_nonce_collateral_demotion_and_amplification() -> ApesResult<AttackPocSummary> {
    let clob_m = app(0xC10B);
    let venue_a = app(0xA004);
    let venue_b = app(0xB004);

    let mut reg = PreferenceRegistry::new();
    reg.register(AppPreferences::new(
        clob_m.clone(),
        1_000,
        vec![
            ScoringClause::linear(MethodMatcher::Exact(selectors::CANCEL), 0, 1_000_000),
            ScoringClause::linear(MethodMatcher::Exact(selectors::ORDER), 0, 0),
        ],
    ))?;
    reg.register(AppPreferences::new(
        venue_a.clone(),
        1_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;
    reg.register(AppPreferences::new(
        venue_b.clone(),
        1_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;

    // Market maker EOA `0xMM` sends:
    // - `tx_0` (nonce 0, fee 100): cross-venue hedge on (Venue_A = 10, Venue_B = 100)
    // - `tx_1` (nonce 1, fee 500): PURE SINGLE-OPINION urgent `CANCEL` on `CLOB_M` (+1,000,000!)
    let mm_hedge_n0 = tx_with(
        1,
        0,
        0x7777,
        Some(0),
        100,
        InteractionDeclaration::Declared(vec![
            AppInteraction {
                app_id: venue_a.clone(),
                methods: vec![DeclaredMethod::new(selectors::SWAP, 10)],
            },
            AppInteraction {
                app_id: venue_b.clone(),
                methods: vec![DeclaredMethod::new(selectors::SWAP, 100)],
            },
        ]),
    );
    let mm_cancel_n1 = tx_with(
        2,
        1,
        0x7777,
        Some(1),
        500,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: clob_m.clone(),
            methods: vec![DeclaredMethod::new(selectors::CANCEL, 0)],
        }]),
    );

    // Sniper sends ONE transaction `tx_snipe` (fee 101, just 1 gwei above `mm_hedge_n0` and
    // 5x cheaper than `mm_cancel_n1`!), declaring `(CLOB_M [ORDER=0], Venue_A [SWAP=100])`:
    // Cycle (with ZERO helper contracts!): `mm_hedge_n0 -(nonce)-> mm_cancel_n1 -> tx_snipe -> mm_hedge_n0`!
    let sniper = tx_with(
        3,
        2,
        0x9999,
        None,
        101,
        InteractionDeclaration::Declared(vec![
            AppInteraction {
                app_id: clob_m.clone(),
                methods: vec![DeclaredMethod::new(selectors::ORDER, 0)],
            },
            AppInteraction {
                app_id: venue_a,
                methods: vec![DeclaredMethod::new(selectors::SWAP, 100)],
            },
        ]),
    );

    // Fails under BOTH Baseline MIP 605 AND AsymmetricCycleBlame because `D = {tx_0, tx_1}`
    // directly imposes `tx_snipe -> tx_1` inside `Y`!
    let base_dag = resolve(
        &reg,
        &[mm_hedge_n0.clone(), mm_cancel_n1.clone(), sniper.clone()],
        &EngineConfig::default(),
    )?;
    let asym_dag = resolve(
        &reg,
        &[mm_hedge_n0.clone(), mm_cancel_n1.clone(), sniper.clone()],
        &EngineConfig {
            cycle_policy: CycleResolutionPolicy::AsymmetricCycleBlame,
            ..EngineConfig::default()
        },
    )?;
    let cancel_sniped_in_both = rank_of(&base_dag.execution_order, 3)
        < rank_of(&base_dag.execution_order, 2)
        && rank_of(&asym_dag.execution_order, 3) < rank_of(&asym_dag.execution_order, 2);

    // Mitigation 1: Dedicated hot-key EOA for single-opinion `CANCEL` (`sender 0x7778 != 0x7777`).
    let mut isolated_cancel = mm_cancel_n1;
    isolated_cancel.sender = SenderId::from_u64(0x7778);
    isolated_cancel.nonce = Some(0);
    let isolated_dag = resolve(
        &reg,
        &[mm_hedge_n0.clone(), isolated_cancel, sniper.clone()],
        &EngineConfig::default(),
    )?;
    let isolated_saved =
        rank_of(&isolated_dag.execution_order, 2) < rank_of(&isolated_dag.execution_order, 3);

    // Mitigation 2: `DemotionGuardrail { abort_on_demotion: true }` on `mm_hedge_n0` aborts
    // cleanly on collateral cycle demotion instead of executing stale hedged legs.
    let mut guarded_hedge = mm_hedge_n0;
    guarded_hedge.guardrail.abort_on_demotion = true;
    let guarded_cancel = tx_with(
        2,
        1,
        0x7777,
        Some(1),
        500,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: clob_m,
            methods: vec![DeclaredMethod::new(selectors::CANCEL, 0)],
        }]),
    );
    let guarded_dag = resolve(
        &reg,
        &[guarded_hedge, guarded_cancel, sniper],
        &EngineConfig {
            enable_guardrails: true,
            ..EngineConfig::default()
        },
    )?;
    let guardrail_aborted = guarded_dag.aborted.len() == 2;

    Ok(AttackPocSummary {
        id: "APES-04",
        title: "Zero-Helper Nonce-Chain Collateral Demotion of Single-Opinion CLOB Cancels",
        mip_sections: "MIP 605 §§3.3.3, 3.3.5 (Demotion set D = {d} U nonce_successors(d))",
        exploit_reproduced: cancel_sniped_in_both,
        mitigation_verified: isolated_saved && guardrail_aborted,
        vulnerable_trace:
            "Sniper (101 gwei) links (CLOB_M, Venue_A) to close `mm_hedge(n=0, 100 gwei) -> mm_cancel(n=1, 500 gwei, +1e6) -> sniper -> mm_hedge`; demoting mm_hedge drags pure single-opinion mm_cancel into D, flipping order to [sniper, mm_hedge, mm_cancel]"
                .to_owned(),
        mitigated_trace:
            "Isolating single-opinion cancels onto a dedicated EOA (or 2D sub-nonce lane) breaks the nonce bridge and restores [mm_cancel, sniper, mm_hedge]; DemotionGuardrail aborts poisoned batches pre-execution"
                .to_owned(),
    })
}

/// Attack 5: Pre-execution static `interaction_list` vs. dynamic runtime branching
/// ("The Static Declaration Dilemma" — §3.4.2 frame-revert griefing vs. multi-opinion demotion).
pub fn poc5_state_dependent_branch_revert_griefing() -> ApesResult<AttackPocSummary> {
    let pool_a = app(0xA005);
    let pool_b = app(0xB005);

    let mut reg = PreferenceRegistry::new();
    for p in [&pool_a, &pool_b] {
        reg.register(AppPreferences::new(
            p.clone(),
            1_000,
            vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
        ))?;
    }

    // Strategy 1 (Tight single-opinion declaration `[(Pool_A, [SWAP])]`):
    // Router simulates off-chain (`Pool_A` best price), declares only `Pool_A` (v=50, fee 40).
    // Attacker `tx_nudge` bids `v=100` on `Pool_A` (executes first, moving `Pool_A` price worse
    // than `Pool_B`), causing router's on-chain fallback `Pool_B.swap()` to REVERT under §3.4.2!
    let router_tight = tx_with(
        1,
        0,
        0x1111,
        None,
        40,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: pool_a.clone(),
            methods: vec![DeclaredMethod::new(selectors::SWAP, 50)],
        }]),
    );
    let attacker_nudge = tx_with(
        2,
        1,
        0x2222,
        None,
        1,
        InteractionDeclaration::Declared(vec![AppInteraction {
            app_id: pool_a.clone(),
            methods: vec![DeclaredMethod::new(selectors::SWAP, 100)],
        }]),
    );
    let tight_dag = resolve(
        &reg,
        &[router_tight.clone(), attacker_nudge],
        &EngineConfig::default(),
    )?;
    let nudged_first =
        rank_of(&tight_dag.execution_order, 2) < rank_of(&tight_dag.execution_order, 1);
    let fallback_pool_b_frame =
        ExecutionFrame::call_selector(pool_b.clone(), selectors::SWAP, None);
    let tight_reverted = check_execution_frame(
        &reg,
        &router_tight,
        &fallback_pool_b_frame,
        ShortCalldataPolicy::BypassPerMip605,
    )
    .is_revert();

    // Strategy 2 (Defensive superset declaration `[(Pool_A, 50), (Pool_B, 50)]`):
    // Avoids §3.4.2 frame revert, BUT flips `router` from `SingleOpinion` to `MultiOpinion`,
    // allowing two higher-fee cyclic counterparties (`45` and `50` gwei vs router's `40` gwei)
    // to demote `router` to the end of the cycle, where live slippage / `DECLAREDPARAM`
    // (`required_min_param = 60 > 50`) now fails!
    let mut router_superset = tx_with(
        1,
        0,
        0x1111,
        None,
        40,
        InteractionDeclaration::Declared(vec![
            AppInteraction {
                app_id: pool_a.clone(),
                methods: vec![DeclaredMethod::new(selectors::SWAP, 50)],
            },
            AppInteraction {
                app_id: pool_b.clone(),
                methods: vec![DeclaredMethod::new(selectors::SWAP, 50)],
            },
        ]),
    );
    let helper_z = app(0xC005);
    let mut cyc_reg = reg;
    cyc_reg.register(AppPreferences::new(
        helper_z.clone(),
        1_000,
        vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
    ))?;
    // Cycle: router(A=50, B=50, fee 40) -> bot1(B=10, Z=100, fee 45) -> bot2(Z=10, A=100, fee 50) -> router!
    let bot1 = tx_with(
        3,
        1,
        0x3333,
        None,
        45,
        InteractionDeclaration::Declared(vec![
            AppInteraction {
                app_id: pool_b.clone(),
                methods: vec![DeclaredMethod::new(selectors::SWAP, 10)],
            },
            AppInteraction {
                app_id: helper_z.clone(),
                methods: vec![DeclaredMethod::new(selectors::SWAP, 100)],
            },
        ]),
    );
    let bot2 = tx_with(
        4,
        2,
        0x4444,
        None,
        50,
        InteractionDeclaration::Declared(vec![
            AppInteraction {
                app_id: helper_z,
                methods: vec![DeclaredMethod::new(selectors::SWAP, 10)],
            },
            AppInteraction {
                app_id: pool_a.clone(),
                methods: vec![DeclaredMethod::new(selectors::SWAP, 100)],
            },
        ]),
    );
    let superset_dag = resolve(
        &cyc_reg,
        &[router_superset.clone(), bot1.clone(), bot2.clone()],
        &EngineConfig::default(),
    )?;
    let router_demoted_last = superset_dag.receipts[2].tx_id == TxId::from_u64(1)
        && superset_dag.receipts[2].reason == OrderingReason::CycleDemoted;
    let stale_param_frame = ExecutionFrame::call_selector(pool_a, selectors::SWAP, Some(60));
    let stale_reverted = check_execution_frame(
        &cyc_reg,
        &router_superset,
        &stale_param_frame,
        ShortCalldataPolicy::BypassPerMip605,
    )
    .is_revert();

    // Mitigation: `DemotionGuardrail { abort_on_demotion: true }` on superset router aborts
    // cleanly at translation/sequencing time instead of burning gas on a post-demotion revert!
    router_superset.guardrail.abort_on_demotion = true;
    let guarded_superset = resolve(
        &cyc_reg,
        &[router_superset, bot1, bot2],
        &EngineConfig {
            enable_guardrails: true,
            ..EngineConfig::default()
        },
    )?;
    let clean_preexec_abort = guarded_superset.aborted.len() == 1
        && guarded_superset.aborted[0].tx_id == TxId::from_u64(1);

    Ok(AttackPocSummary {
        id: "APES-05",
        title: "Static Declaration Dilemma: Branch Frame-Revert Griefing vs. Superset Demotion",
        mip_sections: "MIP 605 §§3.1, 3.3.5, 3.4.2, 3.4.3 (DECLAREDPARAM)",
        exploit_reproduced: nudged_first && tight_reverted && router_demoted_last && stale_reverted,
        mitigation_verified: clean_preexec_abort,
        vulnerable_trace:
            "Tight single-app declaration frame-reverts under §3.4.2 when a 1-tick front-run nudges routing to Pool_B; defensive superset declaration [Pool_A, Pool_B] flips router to MultiOpinion, where cycle demotion pushes it last into a DECLAREDPARAM staleness revert"
                .to_owned(),
        mitigated_trace:
            "Combining superset declarations with DemotionGuardrail (`abort_on_demotion` / `worst_allowed_rank`) drops demoted routes pre-execution without wasting gas on stale reverts"
                .to_owned(),
    })
}

/// Executes all five APES security & edge-case PoCs and returns their structured summaries.
pub fn run_all_attack_pocs() -> ApesResult<Vec<AttackPocSummary>> {
    Ok(vec![
        poc1_scope_flip_and_sender_set_split()?,
        poc2_short_calldata_catchall_evasion()?,
        poc3_int128_intermediate_overflow_and_min_clamping()?,
        poc4_nonce_collateral_demotion_and_amplification()?,
        poc5_state_dependent_branch_revert_griefing()?,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_five_novel_apes_attack_pocs_reproduce_and_verify_mitigations() -> ApesResult<()> {
        let summaries = run_all_attack_pocs()?;
        assert_eq!(summaries.len(), 5);
        for s in &summaries {
            assert!(
                s.exploit_reproduced,
                "{} ({}) did not reproduce exploit",
                s.id, s.title
            );
            assert!(
                s.mitigation_verified,
                "{} ({}) did not verify mitigation",
                s.id, s.title
            );
        }
        Ok(())
    }
}
