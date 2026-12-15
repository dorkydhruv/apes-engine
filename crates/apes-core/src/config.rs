//! Engine configuration and experimental extension toggles.

use serde::{Deserialize, Serialize};

use crate::primitives::{PriorityFee, Score};

/// BAM-inspired priority-tax alignment: caps un-whitelisted multi-opinion preference scores
/// above `score_cap` unless the transaction pays at least `min_priority_fee`.
///
/// Single-opinion transactions and `S`-set whitelisted keeper clauses remain exempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiOpinionFeeFloor {
    pub score_cap: Score,
    pub min_priority_fee: PriorityFee,
}

/// How preference cycles (non-trivial SCCs) are broken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CycleResolutionPolicy {
    /// APES baseline: demote the lowest-fee multi-opinion transactions in the cycle.
    #[default]
    BaselinePriorityFeeDemotion,
    /// Experimental: blame the cycle-closing/bridge transactions rather than single-opinion
    /// victims.
    AsymmetricCycleBlame,
}

/// Configuration for one sequencing run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineConfig {
    pub cycle_policy: CycleResolutionPolicy,
    /// Reject transactions that declare unregistered applications.
    pub strict_registry_check: bool,
    /// Enforce per-transaction `DemotionGuardrail`s (experimental).
    #[serde(default)]
    pub enable_guardrails: bool,
    /// Abort transactions whose expected contiguous nonce predecessor is missing from the
    /// active slot batch (e.g., across Cadence concurrent proposers) rather than scheduling
    /// them across a nonce gap.
    #[serde(default)]
    pub abort_on_nonce_gap: bool,
    /// Partition the resolved DAG into non-conflicting waves and lanes (experimental).
    #[serde(default)]
    pub partition_lanes: bool,
    /// Optional minimum priority-fee floor required for un-whitelisted multi-opinion
    /// transactions to claim preference scores above `score_cap`.
    #[serde(default)]
    pub multi_opinion_fee_floor: Option<MultiOpinionFeeFloor>,
    /// Maximum number of lowest-Default-Order candidates to demote simultaneously per
    /// Tarjan rescan inside large mega-SCCs (`0` or `1` = verbatim MIP 605 single-victim
    /// demotion; e.g. `64` collapses 50k mega-SCC latency by >10x while keeping isolated
    /// `<= 5`-tx cycles identical to MIP 605).
    #[serde(default)]
    pub demotion_batch_size: u32,
    /// Hard consensus DoS cap on cycle-demotion iterations per block. If reached while cyclic
    /// components remain, residual intra-SCC unanimity links are stripped so remaining SCC
    /// vertices fall back deterministically to MIP 605 §3.3.1 Default Order while preserving
    /// all mandatory account nonces and single-opinion bucket chains.
    #[serde(default)]
    pub max_demotions_per_block: Option<u32>,
}
