//! Core domain types for Application-Preferred Execution Sequencing (APES) on Monad.
//!
//! This crate is synchronous, allocation-conscious, and fully deterministic across
//! platforms: it never uses randomized hashers, wall-clock time, or async runtimes.
//!
//! Module overview:
//! - [`primitives`]: fixed-width identifiers, fees, score parameters, canonical tie-break key.
//! - [`interaction`]: static `interaction_list` declarations and opinion scope.
//! - [`scoring`]: application preference clauses (`score = a * v + b`) and the registry.
//! - [`tx`]: transaction envelope and demotion guardrails.
//! - [`reason`]: deterministic receipt reason codes and abort reasons.
//! - [`dag`]: resolved acyclic execution DAG, receipts, waves, and lanes.
//! - [`config`]: engine configuration and experimental extension toggles.
//! - [`error`]: library error type.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod config;
pub mod dag;
pub mod error;
pub mod graph;
pub mod interaction;
pub mod primitives;
pub mod reason;
pub mod resolve;
pub mod runtime;
pub mod scc;
pub mod scoring;
pub mod tx;

pub use config::{CycleResolutionPolicy, EngineConfig, MultiOpinionFeeFloor};
pub use dag::{
    AbortedTx, DagEdge, DagEdgeKind, DecodedReceiptStatusByte, NonceGapTx, ResolvedDag,
    SequencingProvenance, StaleNonceTx, TxSequencingReceipt,
};
pub use error::{ApesError, ApesResult};
pub use interaction::{AppInteraction, DeclaredMethod, InteractionDeclaration, OpinionScope};
pub use primitives::{
    AppId, CanonicalTieBreakKey, DenseTxIndex, MethodId, PriorityFee, Score, ScoreParam, SenderId,
    TxId,
};
pub use reason::{AbortReason, OrderingReason};
pub use resolve::{resolve, resolve_with_base_nonces};
pub use runtime::{
    ExecutionFrame, FrameCheckOutcome, SHORT_CALLDATA_SENTINEL, ShortCalldataPolicy,
    check_execution_frame,
};
pub use scoring::{
    AppPreferences, LinearScore128, MethodMatcher, Mip605Clause, PreferenceRegistry, PreferenceRow,
    ScopeFilter, ScoreAggregation, ScoringClause, SenderFilter, eval_linear_i256,
};
pub use tx::{DemotionGuardrail, SequencedTx};
