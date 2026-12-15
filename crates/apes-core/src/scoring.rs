//! Application preference registration and linear scoring (`score = a * v + b`).
//!
//! Models both general `ScoringClause` lists and MIP 605 §3.2's 4-branch `Mip605Clause`
//! (`singleInSet`, `singleOutOfSet`, `multiInSet`, `multiOutOfSet`) with `int128` slopes
//! and intercepts, exact 256-bit (`I256`) intermediate evaluation, `register()` bound
//! checks, intermediate `__int128`-overflow hazard detection, and `O(1)` endpoint
//! scope-monotonicity auditing.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::MultiOpinionFeeFloor;
use crate::error::{ApesError, ApesResult};
use crate::interaction::{AppInteraction, DeclaredMethod, OpinionScope};
use crate::primitives::{AppId, MethodId, PriorityFee, Score, ScoreParam, SenderId, TxId};
use crate::tx::SequencedTx;

/// One row of the preference matrix `M`: the score each opinionated app assigns a transaction.
///
/// Apps that have no clause matching the transaction are absent (no opinion).
pub type PreferenceRow = BTreeMap<AppId, Score>;

/// Exact two-limb signed 256-bit integer (`value = hi * 2^128 + lo`) used to evaluate
/// `a * v + b` (`a, b: i128`, `v: u64`) without intermediate 128-bit signed overflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct I256 {
    lo: u128,
    hi: i128,
}

impl I256 {
    const fn from_i128(x: i128) -> Self {
        Self {
            lo: x as u128,
            hi: if x < 0 { -1 } else { 0 },
        }
    }

    const fn mul_i128_u64(a: i128, v: u64) -> Self {
        let mag_a: u128 = a.unsigned_abs();
        let v128 = v as u128;
        let a_lo = mag_a & 0xFFFF_FFFF_FFFF_FFFF;
        let a_hi = mag_a >> 64;

        let t0 = a_lo * v128;
        let t1 = a_hi * v128;
        let (p_lo, carry) = t0.overflowing_add(t1 << 64);
        let p_hi_u128 = (t1 >> 64) + (carry as u128);
        // `p_hi_u128 <= 2^64`, so casting to `i128` cannot overflow.
        let p_hi = p_hi_u128 as i128;

        if a < 0 && (p_lo != 0 || p_hi != 0) {
            let (n_lo, borrow) = 0u128.overflowing_sub(p_lo);
            let n_hi = -p_hi - (borrow as i128);
            Self { lo: n_lo, hi: n_hi }
        } else {
            Self { lo: p_lo, hi: p_hi }
        }
    }

    const fn add(self, other: Self) -> Self {
        let (lo, carry) = self.lo.overflowing_add(other.lo);
        let hi = self.hi + other.hi + (carry as i128);
        Self { lo, hi }
    }

    const fn to_i128(self) -> Option<i128> {
        let sign_bit = self.lo >> 127;
        if (self.hi == 0 && sign_bit == 0) || (self.hi == -1 && sign_bit == 1) {
            Some(self.lo as i128)
        } else {
            None
        }
    }
}

/// Evaluates `slope * param + intercept` using exact 256-bit intermediate arithmetic,
/// returning `Some(Score)` iff the final value fits within `int128`.
pub const fn eval_linear_i256(slope: i128, param: u64, intercept: i128) -> Option<Score> {
    let prod = I256::mul_i128_u64(slope, param);
    let sum = prod.add(I256::from_i128(intercept));
    match sum.to_i128() {
        Some(v) => Some(Score(v)),
        None => None,
    }
}

/// MIP 605 §3.2 `LinearScore { int128 slope; int128 intercept; }`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinearScore128 {
    pub slope: i128,
    pub intercept: i128,
}

impl LinearScore128 {
    pub const fn new(slope: i128, intercept: i128) -> Self {
        Self { slope, intercept }
    }

    pub const fn constant(intercept: i128) -> Self {
        Self {
            slope: 0,
            intercept,
        }
    }

    /// Evaluates `slope * param + intercept` via exact 256-bit intermediate math.
    pub fn evaluate_checked(self, param: ScoreParam) -> ApesResult<Score> {
        eval_linear_i256(self.slope, param.0, self.intercept).ok_or(ApesError::ScoreOverflow {
            slope: self.slope,
            intercept: self.intercept,
            param: param.0,
        })
    }

    /// Models a naive fixed-width saturating `int128` client (`(slope * param) + intercept`
    /// without 256-bit widening), used to demonstrate intermediate overflow divergence.
    pub const fn evaluate_naive_saturating_i128(self, param: ScoreParam) -> Score {
        let p = param.0 as i128;
        Score(self.slope.saturating_mul(p).saturating_add(self.intercept))
    }

    /// Checks MIP 605 §3.2's `register()` endpoint condition: both `intercept` (`v = 0`)
    /// and `slope * max_parameter + intercept` (`v = max_parameter`) fit in `int128`.
    pub fn validate_mip605_register(self, max_parameter: u64) -> ApesResult<()> {
        let _ = self.evaluate_checked(ScoreParam(0))?;
        let _ = self.evaluate_checked(ScoreParam(max_parameter))?;
        Ok(())
    }

    /// Returns `true` when MIP 605's endpoint `register()` check passes, YET intermediate
    /// `slope * max_parameter` overflows signed 128-bit (`__int128`) multiplication!
    pub fn has_i128_intermediate_mul_overflow(self, max_parameter: u64) -> bool {
        self.validate_mip605_register(max_parameter).is_ok()
            && self.slope.checked_mul(i128::from(max_parameter)).is_none()
    }
}

/// MIP 605 §3.2 4-branch `Clause` structure (`singleInSet`, `singleOutOfSet`,
/// `multiInSet`, `multiOutOfSet`) over an optional sender set `S`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mip605Clause {
    pub matcher: MethodMatcher,
    pub sender_set: BTreeSet<SenderId>,
    pub single_in_set: LinearScore128,
    pub single_out_of_set: LinearScore128,
    pub multi_in_set: LinearScore128,
    pub multi_out_of_set: LinearScore128,
}

impl Mip605Clause {
    /// Validates all four `LinearScore128` branches against MIP 605 §3.2's `register()` rule.
    pub fn validate_mip605_register(&self, max_parameter: u64) -> ApesResult<()> {
        self.single_in_set.validate_mip605_register(max_parameter)?;
        self.single_out_of_set
            .validate_mip605_register(max_parameter)?;
        self.multi_in_set.validate_mip605_register(max_parameter)?;
        self.multi_out_of_set
            .validate_mip605_register(max_parameter)?;
        Ok(())
    }

    /// `O(1)` endpoint convexity check: returns `true` iff there exists any valid parameter
    /// `v in [0, max_parameter]` where `multiInSet(v) > singleInSet(v)` or
    /// `multiOutOfSet(v) > singleOutOfSet(v)`, which allows callers to inflate their score
    /// unilaterally by appending a dummy opinionated contract to `interaction_list`.
    pub fn has_scope_spoofing_hazard(&self, max_parameter: u64) -> ApesResult<bool> {
        for v in [ScoreParam(0), ScoreParam(max_parameter)] {
            if self.multi_in_set.evaluate_checked(v)? > self.single_in_set.evaluate_checked(v)? {
                return Ok(true);
            }
            if self.multi_out_of_set.evaluate_checked(v)?
                > self.single_out_of_set.evaluate_checked(v)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Lowers this 4-branch MIP 605 clause into equivalent priority-ordered `ScoringClause`s.
    pub fn into_scoring_clauses(self) -> Vec<ScoringClause> {
        let mut out = Vec::with_capacity(4);
        if !self.sender_set.is_empty() {
            out.push(ScoringClause {
                matcher: self.matcher.clone(),
                sender_filter: SenderFilter::AllowList(self.sender_set.clone()),
                scope_filter: ScopeFilter::SingleOpinionOnly,
                coeff_a: self.single_in_set.slope,
                coeff_b: self.single_in_set.intercept,
            });
            out.push(ScoringClause {
                matcher: self.matcher.clone(),
                sender_filter: SenderFilter::AllowList(self.sender_set),
                scope_filter: ScopeFilter::MultiOpinionOnly,
                coeff_a: self.multi_in_set.slope,
                coeff_b: self.multi_in_set.intercept,
            });
        }
        out.push(ScoringClause {
            matcher: self.matcher.clone(),
            sender_filter: SenderFilter::Any,
            scope_filter: ScopeFilter::SingleOpinionOnly,
            coeff_a: self.single_out_of_set.slope,
            coeff_b: self.single_out_of_set.intercept,
        });
        out.push(ScoringClause {
            matcher: self.matcher,
            sender_filter: SenderFilter::Any,
            scope_filter: ScopeFilter::MultiOpinionOnly,
            coeff_a: self.multi_out_of_set.slope,
            coeff_b: self.multi_out_of_set.intercept,
        });
        out
    }
}

/// Which declared methods a clause applies to (`Exact` or MIP 605's `AllOtherSelectors` catch-all).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MethodMatcher {
    Exact(MethodId),
    /// Catch-all clause (`AllOtherSelectors` in MIP 605 §3.2).
    AnyMethod,
}

impl MethodMatcher {
    pub fn matches(&self, method_id: &MethodId) -> bool {
        match self {
            Self::Exact(m) => m == method_id,
            Self::AnyMethod => true,
        }
    }
}

/// Which senders a clause applies to (e.g. privileged oracle keepers).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SenderFilter {
    #[default]
    Any,
    AllowList(BTreeSet<SenderId>),
}

impl SenderFilter {
    pub fn matches(&self, sender: &SenderId) -> bool {
        match self {
            Self::Any => true,
            Self::AllowList(set) => set.contains(sender),
        }
    }
}

/// Whether a clause applies to single-opinion transactions, multi-opinion ones, or both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScopeFilter {
    #[default]
    Any,
    SingleOpinionOnly,
    MultiOpinionOnly,
}

impl ScopeFilter {
    pub fn matches(self, scope: OpinionScope) -> bool {
        match self {
            Self::Any => true,
            Self::SingleOpinionOnly => matches!(scope, OpinionScope::SingleOpinion),
            Self::MultiOpinionOnly => matches!(scope, OpinionScope::MultiOpinion { .. }),
        }
    }
}

/// A scoring rule registered by an opinionated application.
///
/// Evaluates `a * v + b` via exact 256-bit intermediate arithmetic (`I256`) and checks
/// `int128` result bounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoringClause {
    pub matcher: MethodMatcher,
    #[serde(default)]
    pub sender_filter: SenderFilter,
    #[serde(default)]
    pub scope_filter: ScopeFilter,
    pub coeff_a: i128,
    pub coeff_b: i128,
}

impl ScoringClause {
    /// A clause for `matcher` with coefficients `a`, `b`, applying to every sender and scope.
    pub fn linear(matcher: MethodMatcher, coeff_a: i128, coeff_b: i128) -> Self {
        Self {
            matcher,
            sender_filter: SenderFilter::Any,
            scope_filter: ScopeFilter::Any,
            coeff_a,
            coeff_b,
        }
    }

    pub fn applies_to(&self, method_id: &MethodId, sender: &SenderId, scope: OpinionScope) -> bool {
        self.matcher.matches(method_id)
            && self.sender_filter.matches(sender)
            && self.scope_filter.matches(scope)
    }

    /// Computes `a * v + b` via exact 256-bit intermediate arithmetic, returning an error
    /// if the final score exceeds `int128`.
    pub fn evaluate_checked(&self, param: ScoreParam) -> ApesResult<Score> {
        LinearScore128::new(self.coeff_a, self.coeff_b).evaluate_checked(param)
    }

    /// Infallible convenience wrapper saturating only if an unregistered out-of-range
    /// `i128` coefficient combination overflows final `int128` bounds.
    pub const fn evaluate(&self, param: ScoreParam) -> Score {
        match eval_linear_i256(self.coeff_a, param.0, self.coeff_b) {
            Some(s) => s,
            None => {
                if self.coeff_a >= 0 {
                    Score(i128::MAX)
                } else {
                    Score(i128::MIN)
                }
            }
        }
    }
}

/// How an app combines scores when a transaction declares several of its methods.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScoreAggregation {
    /// Lowest per-method score (`U_A(t) = min { ... }` in MIP 605 §3.2).
    #[default]
    Min,
    /// Highest per-method score.
    Max,
    /// Score of the first declared method that matches any clause.
    FirstMatch,
}

/// Preferences an opinionated application registers on-chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPreferences {
    pub app_id: AppId,
    /// Largest parameter `v` a transaction may declare for this app.
    pub max_parameter: u64,
    #[serde(default)]
    pub aggregation: ScoreAggregation,
    /// Clauses in priority order; the first applicable clause scores a method.
    pub clauses: Vec<ScoringClause>,
}

impl AppPreferences {
    pub fn new(app_id: AppId, max_parameter: u64, clauses: Vec<ScoringClause>) -> Self {
        Self {
            app_id,
            max_parameter,
            aggregation: ScoreAggregation::default(),
            clauses,
        }
    }

    /// Validates MIP 605 §3.2's `register()` bounds (`b_i` and `a_i * max_parameter + b_i`
    /// fit in `int128` for every clause).
    pub fn validate_mip605_register(&self) -> ApesResult<()> {
        for c in &self.clauses {
            LinearScore128::new(c.coeff_a, c.coeff_b)
                .validate_mip605_register(self.max_parameter)?;
        }
        Ok(())
    }

    /// Returns `true` if `method_id` is ranked by any clause of this application
    /// (used by MIP 605 §3.4.2 runtime method enforcement).
    pub fn ranks_method(&self, method_id: &MethodId) -> bool {
        self.clauses.iter().any(|c| c.matcher.matches(method_id))
    }

    /// Returns `true` if this application registered a catch-all (`AnyMethod` / `AllOtherSelectors`) clause.
    pub fn has_catch_all_clause(&self) -> bool {
        self.clauses
            .iter()
            .any(|c| matches!(c.matcher, MethodMatcher::AnyMethod))
    }

    /// Scores a single declared method, enforcing `max_parameter` and `int128` result bounds.
    ///
    /// Returns `Ok(None)` if no clause applies.
    pub fn score_method(
        &self,
        tx_id: &TxId,
        sender: &SenderId,
        scope: OpinionScope,
        method: &DeclaredMethod,
    ) -> ApesResult<Option<Score>> {
        self.score_method_with_floor(tx_id, sender, scope, method, PriorityFee(0), None)
    }

    /// Scores a single declared method, optionally clamping un-whitelisted multi-opinion
    /// scores above `floor.score_cap` when `priority_fee < floor.min_priority_fee`.
    pub fn score_method_with_floor(
        &self,
        tx_id: &TxId,
        sender: &SenderId,
        scope: OpinionScope,
        method: &DeclaredMethod,
        priority_fee: PriorityFee,
        multi_opinion_fee_floor: Option<MultiOpinionFeeFloor>,
    ) -> ApesResult<Option<Score>> {
        if method.param.0 > self.max_parameter {
            return Err(ApesError::ScoreParamOutOfBounds {
                tx_id: tx_id.clone(),
                app_id: self.app_id.clone(),
                method_id: method.method_id.clone(),
                param: method.param.0,
                max_parameter: self.max_parameter,
            });
        }
        let Some(clause) = self
            .clauses
            .iter()
            .find(|c| c.applies_to(&method.method_id, sender, scope))
        else {
            return Ok(None);
        };
        let mut score = clause.evaluate_checked(method.param)?;
        if matches!(scope, OpinionScope::MultiOpinion { .. })
            && let Some(floor) = multi_opinion_fee_floor
            && priority_fee < floor.min_priority_fee
            && matches!(clause.sender_filter, SenderFilter::Any)
            && score > floor.score_cap
        {
            score = floor.score_cap;
        }
        Ok(Some(score))
    }

    /// Computes `M(t, A)` for one interaction entry, aggregating across declared methods.
    ///
    /// Every declared parameter is bounds-checked, even after `FirstMatch` has found a score.
    pub fn score_interaction(
        &self,
        tx_id: &TxId,
        sender: &SenderId,
        scope: OpinionScope,
        interaction: &AppInteraction,
    ) -> ApesResult<Option<Score>> {
        self.score_interaction_with_floor(tx_id, sender, scope, interaction, PriorityFee(0), None)
    }

    /// Computes `M(t, A)` for one interaction entry with optional multi-opinion priority-fee floor.
    pub fn score_interaction_with_floor(
        &self,
        tx_id: &TxId,
        sender: &SenderId,
        scope: OpinionScope,
        interaction: &AppInteraction,
        priority_fee: PriorityFee,
        multi_opinion_fee_floor: Option<MultiOpinionFeeFloor>,
    ) -> ApesResult<Option<Score>> {
        if interaction.app_id != self.app_id {
            return Err(ApesError::AppIdMismatch {
                expected: self.app_id.clone(),
                actual: interaction.app_id.clone(),
            });
        }
        let mut acc: Option<Score> = None;
        for method in &interaction.methods {
            let Some(score) = self.score_method_with_floor(
                tx_id,
                sender,
                scope,
                method,
                priority_fee,
                multi_opinion_fee_floor,
            )?
            else {
                continue;
            };
            acc = Some(match (acc, self.aggregation) {
                (None, _) => score,
                (Some(prev), ScoreAggregation::Min) => prev.min(score),
                (Some(prev), ScoreAggregation::Max) => prev.max(score),
                (Some(prev), ScoreAggregation::FirstMatch) => prev,
            });
        }
        Ok(acc)
    }
}

/// On-chain registry of opinionated applications, keyed deterministically by `AppId`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferenceRegistry {
    apps: BTreeMap<AppId, AppPreferences>,
}

impl PreferenceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an application, validating MIP 605 §3.2 `int128` score bounds and rejecting
    /// duplicate registrations.
    pub fn register(&mut self, prefs: AppPreferences) -> ApesResult<()> {
        prefs.validate_mip605_register()?;
        if self.apps.contains_key(&prefs.app_id) {
            return Err(ApesError::DuplicateAppRegistration {
                app_id: prefs.app_id,
            });
        }
        self.apps.insert(prefs.app_id.clone(), prefs);
        Ok(())
    }

    pub fn get(&self, app_id: &AppId) -> Option<&AppPreferences> {
        self.apps.get(app_id)
    }

    pub fn is_opinionated(&self, app_id: &AppId) -> bool {
        self.apps.contains_key(app_id)
    }

    pub fn len(&self) -> usize {
        self.apps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    /// Registered applications in ascending `AppId` order.
    pub fn iter(&self) -> impl Iterator<Item = &AppPreferences> {
        self.apps.values()
    }

    /// Computes the preference-matrix row for `tx`.
    ///
    /// Undeclared apps contribute nothing. Declared but unregistered apps are skipped, unless
    /// `strict` is set, in which case they are an error.
    pub fn score_tx(&self, tx: &SequencedTx, strict: bool) -> ApesResult<PreferenceRow> {
        self.score_tx_with_floor(tx, strict, None)
    }

    /// Computes the preference-matrix row for `tx` with an optional multi-opinion fee floor.
    pub fn score_tx_with_floor(
        &self,
        tx: &SequencedTx,
        strict: bool,
        multi_opinion_fee_floor: Option<MultiOpinionFeeFloor>,
    ) -> ApesResult<PreferenceRow> {
        let scope = tx.interactions.scope();
        let mut row = PreferenceRow::new();
        for entry in tx.interactions.entries() {
            let Some(prefs) = self.apps.get(&entry.app_id) else {
                if strict {
                    return Err(ApesError::UnregisteredApp {
                        tx_id: tx.tx_id.clone(),
                        app_id: entry.app_id.clone(),
                    });
                }
                continue;
            };
            if let Some(score) = prefs.score_interaction_with_floor(
                &tx.tx_id,
                &tx.sender,
                scope,
                entry,
                tx.priority_fee,
                multi_opinion_fee_floor,
            )? {
                row.insert(entry.app_id.clone(), score);
            }
        }
        Ok(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interaction::InteractionDeclaration;
    use crate::primitives::PriorityFee;
    use crate::tx::DemotionGuardrail;

    const SWAP: u32 = 0x0000_0001;
    const UPDATE: u32 = 0x0000_0002;
    const CANCEL: u32 = 0x0000_0003;

    fn app(n: u64) -> AppId {
        AppId::from_u64(n)
    }

    fn method(m: u32) -> MethodId {
        MethodId::from_u32(m)
    }

    fn interaction(app_n: u64, methods: &[(u32, u64)]) -> AppInteraction {
        AppInteraction {
            app_id: app(app_n),
            methods: methods
                .iter()
                .map(|&(m, v)| DeclaredMethod::new(method(m), v))
                .collect(),
        }
    }

    fn tx(id: u64, sender: u64, interactions: InteractionDeclaration) -> SequencedTx {
        SequencedTx {
            tx_id: TxId::from_u64(id),
            tx_index: 0,
            sender: SenderId::from_u64(sender),
            nonce: None,
            priority_fee: PriorityFee(0),
            interactions,
            guardrail: DemotionGuardrail::default(),
        }
    }

    #[test]
    fn linear_evaluation_extremes_and_i256_intermediate_widening() -> ApesResult<()> {
        let c = ScoringClause::linear(
            MethodMatcher::AnyMethod,
            i128::from(i64::MAX),
            i128::from(i64::MAX),
        );
        assert_eq!(
            c.evaluate(ScoreParam(u64::MAX)).0,
            i128::from(i64::MAX) * i128::from(u64::MAX) + i128::from(i64::MAX)
        );
        let c = ScoringClause::linear(
            MethodMatcher::AnyMethod,
            i128::from(i64::MIN),
            i128::from(i64::MIN),
        );
        assert_eq!(
            c.evaluate(ScoreParam(u64::MAX)).0,
            i128::from(i64::MIN) * i128::from(u64::MAX) + i128::from(i64::MIN)
        );

        // Critical MIP 605 §3.2 boundary case: `slope = i128::MAX`, `intercept = i128::MIN`,
        // `max_parameter = 2`. Both endpoints fit in `i128`, yet `slope * 2` overflows `i128`!
        let ls = LinearScore128::new(i128::MAX, i128::MIN);
        ls.validate_mip605_register(2)?;
        assert!(ls.has_i128_intermediate_mul_overflow(2));
        assert_eq!(ls.evaluate_checked(ScoreParam(0))?, Score(i128::MIN));
        assert_eq!(ls.evaluate_checked(ScoreParam(1))?, Score(-1));
        assert_eq!(ls.evaluate_checked(ScoreParam(2))?, Score(i128::MAX - 1));
        // Naive saturating `i128` collapses `v = 2` to `-1 == score(v = 1)`!
        assert_eq!(ls.evaluate_naive_saturating_i128(ScoreParam(2)), Score(-1));
        Ok(())
    }

    #[test]
    fn first_applicable_clause_wins_and_sender_filter_applies() -> ApesResult<()> {
        let keeper = SenderId::from_u64(42);
        let prefs = AppPreferences::new(
            app(1),
            1_000,
            vec![
                ScoringClause {
                    matcher: MethodMatcher::Exact(method(UPDATE)),
                    sender_filter: SenderFilter::AllowList(BTreeSet::from([keeper.clone()])),
                    scope_filter: ScopeFilter::Any,
                    coeff_a: 0,
                    coeff_b: 1_000_000,
                },
                ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0),
            ],
        );
        let i = interaction(1, &[(UPDATE, 5)]);
        let t = TxId::ZERO;
        assert_eq!(
            prefs.score_interaction(&t, &keeper, OpinionScope::SingleOpinion, &i)?,
            Some(Score(1_000_000))
        );
        assert_eq!(
            prefs.score_interaction(&t, &SenderId::from_u64(7), OpinionScope::SingleOpinion, &i)?,
            Some(Score(5))
        );
        Ok(())
    }

    #[test]
    fn scope_filter_distinguishes_single_and_multi_opinion() -> ApesResult<()> {
        let prefs = AppPreferences::new(
            app(1),
            100,
            vec![
                ScoringClause {
                    scope_filter: ScopeFilter::SingleOpinionOnly,
                    ..ScoringClause::linear(MethodMatcher::Exact(method(SWAP)), 0, 10)
                },
                ScoringClause {
                    scope_filter: ScopeFilter::MultiOpinionOnly,
                    ..ScoringClause::linear(MethodMatcher::Exact(method(SWAP)), 0, 1)
                },
            ],
        );
        let i = interaction(1, &[(SWAP, 0)]);
        let s = SenderId::ZERO;
        let t = TxId::ZERO;
        assert_eq!(
            prefs.score_interaction(&t, &s, OpinionScope::SingleOpinion, &i)?,
            Some(Score(10))
        );
        assert_eq!(
            prefs.score_interaction(&t, &s, OpinionScope::MultiOpinion { app_count: 2 }, &i)?,
            Some(Score(1))
        );
        Ok(())
    }

    #[test]
    fn max_parameter_is_enforced() {
        let prefs = AppPreferences::new(
            app(1),
            10,
            vec![ScoringClause::linear(MethodMatcher::AnyMethod, 1, 0)],
        );
        let i = interaction(1, &[(SWAP, 11)]);
        assert!(matches!(
            prefs.score_interaction(
                &TxId::ZERO,
                &SenderId::ZERO,
                OpinionScope::SingleOpinion,
                &i
            ),
            Err(ApesError::ScoreParamOutOfBounds {
                param: 11,
                max_parameter: 10,
                ..
            })
        ));
    }

    #[test]
    fn aggregation_modes() -> ApesResult<()> {
        let clauses = vec![
            ScoringClause::linear(MethodMatcher::Exact(method(CANCEL)), 0, 100),
            ScoringClause::linear(MethodMatcher::Exact(method(SWAP)), 0, 10),
        ];
        let i = interaction(1, &[(SWAP, 0), (0xffff, 0), (CANCEL, 0)]);
        let (t, s, sc) = (TxId::ZERO, SenderId::ZERO, OpinionScope::SingleOpinion);

        let mut prefs = AppPreferences::new(app(1), 0, clauses);
        assert_eq!(prefs.score_interaction(&t, &s, sc, &i)?, Some(Score(10)));
        prefs.aggregation = ScoreAggregation::Max;
        assert_eq!(prefs.score_interaction(&t, &s, sc, &i)?, Some(Score(100)));
        prefs.aggregation = ScoreAggregation::FirstMatch;
        assert_eq!(prefs.score_interaction(&t, &s, sc, &i)?, Some(Score(10)));

        let unmatched = interaction(1, &[(0xffff, 0)]);
        assert_eq!(prefs.score_interaction(&t, &s, sc, &unmatched)?, None);
        Ok(())
    }

    #[test]
    fn score_interaction_rejects_wrong_app() {
        let prefs = AppPreferences::new(app(1), 0, vec![]);
        assert!(matches!(
            prefs.score_interaction(
                &TxId::ZERO,
                &SenderId::ZERO,
                OpinionScope::SingleOpinion,
                &interaction(2, &[(SWAP, 0)])
            ),
            Err(ApesError::AppIdMismatch { .. })
        ));
    }

    #[test]
    fn registry_builds_preference_rows_and_rejects_invalid_i128_register() -> ApesResult<()> {
        let mut reg = PreferenceRegistry::new();
        reg.register(AppPreferences::new(
            app(1),
            1_000,
            vec![ScoringClause::linear(MethodMatcher::AnyMethod, 2, 0)],
        ))?;
        reg.register(AppPreferences::new(
            app(2),
            1_000,
            vec![ScoringClause::linear(MethodMatcher::AnyMethod, -1, 50)],
        ))?;
        assert!(matches!(
            reg.register(AppPreferences::new(app(1), 0, vec![])),
            Err(ApesError::DuplicateAppRegistration { .. })
        ));
        assert!(matches!(
            reg.register(AppPreferences::new(
                app(3),
                2,
                vec![ScoringClause::linear(
                    MethodMatcher::AnyMethod,
                    i128::MAX,
                    0
                )],
            )),
            Err(ApesError::ScoreOverflow { .. })
        ));

        let t = tx(
            1,
            1,
            InteractionDeclaration::Declared(vec![
                interaction(2, &[(SWAP, 10)]),
                interaction(1, &[(SWAP, 10)]),
                interaction(99, &[(SWAP, 0)]),
            ]),
        );
        let row = reg.score_tx(&t, false)?;
        assert_eq!(
            row.into_iter().collect::<Vec<_>>(),
            vec![(app(1), Score(20)), (app(2), Score(40))]
        );
        assert!(matches!(
            reg.score_tx(&t, true),
            Err(ApesError::UnregisteredApp { .. })
        ));

        let wildcard = tx(2, 1, InteractionDeclaration::Wildcard);
        assert!(reg.score_tx(&wildcard, true)?.is_empty());
        Ok(())
    }
}
