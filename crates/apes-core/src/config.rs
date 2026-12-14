//! Engine configuration and experimental extension toggles.

use serde::{Deserialize, Serialize};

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
}
