//! Transaction envelope and demotion guardrails.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{ApesError, ApesResult};
use crate::interaction::{InteractionDeclaration, OpinionScope};
use crate::primitives::{CanonicalTieBreakKey, PriorityFee, SenderId, TxId};
use crate::reason::AbortReason;

/// Experimental guardrail: abort cleanly instead of executing against stale state after demotion.
///
/// Execution ranks are 0-based, with `0` executing first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemotionGuardrail {
    /// Abort if this transaction is demoted at all during cycle resolution.
    #[serde(default)]
    pub abort_on_demotion: bool,
    /// Abort if the final execution rank is greater than this (inclusive bound).
    #[serde(default)]
    pub worst_allowed_rank: Option<u32>,
    /// Abort if the transaction is demoted more than this many times.
    #[serde(default)]
    pub max_demotions: Option<u32>,
    /// BAM-inspired sub-slot rank-slippage TTL: abort if `execution_rank` slips more than
    /// this many positions behind the transaction's baseline Default Order rank
    /// (`execution_rank > default_rank + max_rank_slippage`), protecting even single-opinion
    /// victims displaced by external cycle trampolines.
    #[serde(default)]
    pub max_rank_slippage: Option<u32>,
}

impl DemotionGuardrail {
    /// True if no guardrail is configured.
    pub fn is_unbounded(&self) -> bool {
        !self.abort_on_demotion
            && self.worst_allowed_rank.is_none()
            && self.max_demotions.is_none()
            && self.max_rank_slippage.is_none()
    }

    /// Checks absolute demotion and rank bounds (without comparing against `default_rank`).
    pub fn check(&self, demotion_count: u32, execution_rank: u32) -> Option<AbortReason> {
        self.check_with_default_rank(demotion_count, execution_rank, execution_rank)
    }

    /// Checks all guardrail bounds including sub-slot rank-slippage TTL relative to `default_rank`.
    ///
    /// Checks run in a fixed order (`abort_on_demotion`, `max_demotions`,
    /// `worst_allowed_rank`, `max_rank_slippage`) so the abort reason is deterministic.
    pub fn check_with_default_rank(
        &self,
        demotion_count: u32,
        default_rank: u32,
        execution_rank: u32,
    ) -> Option<AbortReason> {
        if self.abort_on_demotion && demotion_count > 0 {
            return Some(AbortReason::AbortedOnCycleDemotion { demotion_count });
        }
        if let Some(max_demotions) = self.max_demotions
            && demotion_count > max_demotions
        {
            return Some(AbortReason::ExceededMaxDemotions {
                demotion_count,
                max_demotions,
            });
        }
        if let Some(worst_allowed_rank) = self.worst_allowed_rank
            && execution_rank > worst_allowed_rank
        {
            return Some(AbortReason::ExceededWorstAllowedRank {
                actual_rank: execution_rank,
                worst_allowed_rank,
            });
        }
        if let Some(max_slippage) = self.max_rank_slippage
            && execution_rank > default_rank.saturating_add(max_slippage)
        {
            return Some(AbortReason::ExceededMaxRankSlippage {
                default_rank,
                actual_rank: execution_rank,
                max_slippage,
            });
        }
        None
    }
}

/// A transaction submitted for APES sequencing within a block/batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencedTx {
    pub tx_id: TxId,
    /// Position in the proposer's original batch; the second canonical tie-breaker.
    pub tx_index: u32,
    pub sender: SenderId,
    /// Optional account nonce (MIP 605 §3.3.3). Same-sender transactions with `Some(nonce)`
    /// form hard sequential nonce edges in ascending nonce order.
    #[serde(default)]
    pub nonce: Option<u64>,
    pub priority_fee: PriorityFee,
    pub interactions: InteractionDeclaration,
    #[serde(default)]
    pub guardrail: DemotionGuardrail,
}

impl SequencedTx {
    pub fn scope(&self) -> OpinionScope {
        self.interactions.scope()
    }

    pub fn is_wildcard(&self) -> bool {
        matches!(self.interactions, InteractionDeclaration::Wildcard)
    }

    /// Canonical tie-break key that borrows this transaction's id.
    pub fn tie_break_key(&self) -> CanonicalTieBreakKey<'_> {
        CanonicalTieBreakKey {
            priority_fee: self.priority_fee,
            tx_index: self.tx_index,
            tx_id: &self.tx_id,
        }
    }

    /// Validates the transaction's `interaction_list` structure.
    pub fn validate(&self) -> ApesResult<()> {
        self.interactions.validate_structure(&self.tx_id)
    }
}

/// Validates every transaction in a batch and rejects duplicate transaction ids or
/// duplicate `(sender, nonce)` pairs.
pub fn validate_batch(txs: &[SequencedTx]) -> ApesResult<()> {
    let mut seen: BTreeSet<&TxId> = BTreeSet::new();
    let mut seen_nonces: BTreeSet<(&SenderId, u64)> = BTreeSet::new();
    for tx in txs {
        if !seen.insert(&tx.tx_id) {
            return Err(ApesError::DuplicateTxId {
                tx_id: tx.tx_id.clone(),
            });
        }
        if let Some(nonce) = tx.nonce
            && !seen_nonces.insert((&tx.sender, nonce))
        {
            return Err(ApesError::DuplicateSenderNonce {
                sender: tx.sender.clone(),
                nonce,
            });
        }
        tx.validate()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(id: u64, idx: u32, fee: u128) -> SequencedTx {
        SequencedTx {
            tx_id: TxId::from_u64(id),
            tx_index: idx,
            sender: SenderId::from_u64(1),
            nonce: None,
            priority_fee: PriorityFee(fee),
            interactions: InteractionDeclaration::Wildcard,
            guardrail: DemotionGuardrail::default(),
        }
    }

    #[test]
    fn guardrail_unbounded_never_aborts() {
        let g = DemotionGuardrail::default();
        assert!(g.is_unbounded());
        assert_eq!(g.check(100, u32::MAX), None);
    }

    #[test]
    fn guardrail_check_order_is_deterministic() {
        let g = DemotionGuardrail {
            abort_on_demotion: true,
            worst_allowed_rank: Some(0),
            max_demotions: Some(0),
            max_rank_slippage: Some(0),
        };
        assert_eq!(g.check(0, 0), None);
        assert_eq!(
            g.check(2, 9),
            Some(AbortReason::AbortedOnCycleDemotion { demotion_count: 2 })
        );

        let g = DemotionGuardrail {
            max_demotions: Some(1),
            worst_allowed_rank: Some(3),
            max_rank_slippage: Some(1),
            ..DemotionGuardrail::default()
        };
        assert_eq!(g.check(1, 3), None);
        assert_eq!(
            g.check(2, 9),
            Some(AbortReason::ExceededMaxDemotions {
                demotion_count: 2,
                max_demotions: 1
            })
        );
        assert_eq!(
            g.check(1, 4),
            Some(AbortReason::ExceededWorstAllowedRank {
                actual_rank: 4,
                worst_allowed_rank: 3
            })
        );
        assert_eq!(g.check_with_default_rank(0, 0, 1), None);
        assert_eq!(
            g.check_with_default_rank(0, 0, 2),
            Some(AbortReason::ExceededMaxRankSlippage {
                default_rank: 0,
                actual_rank: 2,
                max_slippage: 1,
            })
        );
    }

    #[test]
    fn sorting_by_tie_break_key() {
        let mut txs = [tx(3, 2, 5), tx(1, 0, 1), tx(2, 1, 5)];
        txs.sort_by(|a, b| a.tie_break_key().cmp(&b.tie_break_key()));
        let ids: Vec<_> = txs.iter().map(|t| t.tx_id.clone()).collect();
        assert_eq!(
            ids,
            vec![TxId::from_u64(2), TxId::from_u64(3), TxId::from_u64(1)]
        );
    }

    #[test]
    fn batch_rejects_duplicate_ids_and_sender_nonces() {
        assert_eq!(validate_batch(&[tx(1, 0, 0), tx(2, 1, 0)]), Ok(()));
        assert!(matches!(
            validate_batch(&[tx(1, 0, 0), tx(1, 1, 0)]),
            Err(ApesError::DuplicateTxId { .. })
        ));
        let mut a = tx(1, 0, 0);
        let mut b = tx(2, 1, 0);
        a.nonce = Some(7);
        b.nonce = Some(7);
        assert!(matches!(
            validate_batch(&[a, b]),
            Err(ApesError::DuplicateSenderNonce { nonce: 7, .. })
        ));
    }
}
