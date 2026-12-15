//! Deterministic sequencing reason codes and guardrail abort reasons.

use serde::{Deserialize, Serialize};

/// Why a transaction ended up at its execution position. Emitted in sequencing receipts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OrderingReason {
    /// Placed by a unanimous preference across all apps with a stake in it.
    Unanimous,
    /// No app preference applied; ordered by the canonical fee/index/id tie-breaker.
    FeeTieBreak,
    /// Demoted to break a preference cycle.
    CycleDemoted,
    /// Wildcard/legacy transaction, ordered after all declaring transactions.
    Wildcard,
}

impl OrderingReason {
    /// Stable numeric code for compact receipts.
    pub const fn code(self) -> u8 {
        match self {
            Self::Unanimous => 0,
            Self::FeeTieBreak => 1,
            Self::CycleDemoted => 2,
            Self::Wildcard => 3,
        }
    }
}

/// Why a transaction was dropped (by its demotion guardrail or a missing/aborted nonce
/// predecessor) instead of executing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AbortReason {
    AbortedOnCycleDemotion {
        demotion_count: u32,
    },
    ExceededMaxDemotions {
        demotion_count: u32,
        max_demotions: u32,
    },
    ExceededWorstAllowedRank {
        actual_rank: u32,
        worst_allowed_rank: u32,
    },
    /// Sub-slot rank-slippage TTL: transaction slipped more than `max_slippage` positions
    /// behind its baseline priority-fee Default Order rank.
    ExceededMaxRankSlippage {
        default_rank: u32,
        actual_rank: u32,
        max_slippage: u32,
    },
    /// Expected contiguous account nonce predecessor was absent from the slot proposal set
    /// (e.g., delayed or dropped across Cadence concurrent proposers).
    MissingNoncePredecessor {
        expected_nonce: u64,
        actual_nonce: u64,
    },
    /// Transaction carried an already-executed account nonce (`actual_nonce < min_valid_nonce`)
    /// from a lagging Cadence proposer view.
    StaleNonce {
        min_valid_nonce: u64,
        actual_nonce: u64,
    },
    /// An earlier same-sender transaction in this batch was aborted, preventing this higher
    /// nonce from executing out of sequence.
    NoncePredecessorAborted {
        predecessor_nonce: u64,
        actual_nonce: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_codes_are_stable() {
        assert_eq!(OrderingReason::Unanimous.code(), 0);
        assert_eq!(OrderingReason::FeeTieBreak.code(), 1);
        assert_eq!(OrderingReason::CycleDemoted.code(), 2);
        assert_eq!(OrderingReason::Wildcard.code(), 3);
    }
}
