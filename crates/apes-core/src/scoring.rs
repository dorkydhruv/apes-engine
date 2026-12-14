//! Application preference registration and linear scoring (`score = a * v + b`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{ApesError, ApesResult};
use crate::interaction::{AppInteraction, DeclaredMethod, OpinionScope};
use crate::primitives::{AppId, MethodId, Score, ScoreParam, SenderId, TxId};
use crate::tx::SequencedTx;

/// One row of the preference matrix `M`: the score each opinionated app assigns a transaction.
///
/// Apps that have no clause matching the transaction are absent (no opinion).
pub type PreferenceRow = BTreeMap<AppId, Score>;

/// Which declared methods a clause applies to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MethodMatcher {
    Exact(MethodId),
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
/// Evaluates `a * v + b` in `i128`, so no combination of `i64` coefficients and `u64`
/// parameters can overflow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoringClause {
    pub matcher: MethodMatcher,
    #[serde(default)]
    pub sender_filter: SenderFilter,
    #[serde(default)]
    pub scope_filter: ScopeFilter,
    pub coeff_a: i64,
    pub coeff_b: i64,
}

impl ScoringClause {
    /// A clause for `method` with coefficients `a`, `b`, applying to every sender and scope.
    pub fn linear(matcher: MethodMatcher, coeff_a: i64, coeff_b: i64) -> Self {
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

    /// Computes `a * v + b`.
    pub fn evaluate(&self, param: ScoreParam) -> Score {
        Score(i128::from(self.coeff_a) * i128::from(param.0) + i128::from(self.coeff_b))
    }
}

/// How an app combines scores when a transaction declares several of its methods.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScoreAggregation {
    /// Lowest per-method score. Bundling a high-priority method cannot inflate the score.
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

    /// Scores a single declared method, enforcing `max_parameter`.
    ///
    /// Returns `Ok(None)` if no clause applies.
    pub fn score_method(
        &self,
        tx_id: &TxId,
        sender: &SenderId,
        scope: OpinionScope,
        method: &DeclaredMethod,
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
        Ok(self
            .clauses
            .iter()
            .find(|c| c.applies_to(&method.method_id, sender, scope))
            .map(|c| c.evaluate(method.param)))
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
        if interaction.app_id != self.app_id {
            return Err(ApesError::AppIdMismatch {
                expected: self.app_id.clone(),
                actual: interaction.app_id.clone(),
            });
        }
        let mut acc: Option<Score> = None;
        for method in &interaction.methods {
            let Some(score) = self.score_method(tx_id, sender, scope, method)? else {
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

    /// Registers an application. Fails if the app is already registered.
    pub fn register(&mut self, prefs: AppPreferences) -> ApesResult<()> {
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
            if let Some(score) = prefs.score_interaction(&tx.tx_id, &tx.sender, scope, entry)? {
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
    fn linear_evaluation_extremes_do_not_overflow() {
        let c = ScoringClause::linear(MethodMatcher::AnyMethod, i64::MAX, i64::MAX);
        assert_eq!(
            c.evaluate(ScoreParam(u64::MAX)).0,
            i128::from(i64::MAX) * i128::from(u64::MAX) + i128::from(i64::MAX)
        );
        let c = ScoringClause::linear(MethodMatcher::AnyMethod, i64::MIN, i64::MIN);
        assert_eq!(
            c.evaluate(ScoreParam(u64::MAX)).0,
            i128::from(i64::MIN) * i128::from(u64::MAX) + i128::from(i64::MIN)
        );
        let c = ScoringClause::linear(MethodMatcher::AnyMethod, 3, -7);
        assert_eq!(c.evaluate(ScoreParam(5)), Score(8));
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
        // Declared order: SWAP (10), UNKNOWN (no clause), CANCEL (100).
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
    fn registry_builds_preference_rows() -> ApesResult<()> {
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
