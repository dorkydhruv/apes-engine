//! Library error type for `apes-core`.

use thiserror::Error;

use crate::primitives::{AppId, MethodId, SenderId, TxId};

/// Convenience alias for results produced by `apes-core`.
pub type ApesResult<T> = Result<T, ApesError>;

/// Errors produced while validating inputs or resolving an execution order.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApesError {
    #[error("duplicate transaction id {tx_id}")]
    DuplicateTxId { tx_id: TxId },

    #[error("duplicate nonce {nonce} for sender {sender}")]
    DuplicateSenderNonce { sender: SenderId, nonce: u64 },

    #[error("transaction batch length {len} exceeds u32 index capacity")]
    BatchTooLarge { len: usize },

    #[error("transaction {tx_id} declares application {app_id} more than once")]
    DuplicateAppDeclaration { tx_id: TxId, app_id: AppId },

    #[error("transaction {tx_id} declares application {app_id} with an empty method list")]
    EmptyMethodList { tx_id: TxId, app_id: AppId },

    #[error(
        "transaction {tx_id} declares method {method_id} on application {app_id} more than once"
    )]
    DuplicateMethodDeclaration {
        tx_id: TxId,
        app_id: AppId,
        method_id: MethodId,
    },

    #[error(
        "transaction {tx_id} declares parameter {param} for method {method_id} on application {app_id}, \
         exceeding max_parameter {max_parameter}"
    )]
    ScoreParamOutOfBounds {
        tx_id: TxId,
        app_id: AppId,
        method_id: MethodId,
        param: u64,
        max_parameter: u64,
    },

    #[error("transaction {tx_id} declares unregistered opinionated application {app_id}")]
    UnregisteredApp { tx_id: TxId, app_id: AppId },

    #[error("application {app_id} is already registered")]
    DuplicateAppRegistration { app_id: AppId },

    #[error("application preferences were looked up for {expected} but describe {actual}")]
    AppIdMismatch { expected: AppId, actual: AppId },

    #[error(
        "clause score a*v + b overflows int128 bounds for slope={slope}, intercept={intercept}, param={param}"
    )]
    ScoreOverflow {
        slope: i128,
        intercept: i128,
        param: u64,
    },

    #[error("invalid hex identifier: {0}")]
    InvalidHex(String),

    #[error("resolved DAG invariant violated: {0}")]
    DagInvariant(String),
}
