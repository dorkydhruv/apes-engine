//! MIP 605 §3.4 runtime execution-frame enforcement (`interaction_list` method check,
//! `< 4`-byte short-calldata handling, and `DECLAREDPARAM` parameter validation).

use serde::{Deserialize, Serialize};

use crate::interaction::InteractionDeclaration;
use crate::primitives::{AppId, MethodId};
use crate::scoring::PreferenceRegistry;
use crate::tx::SequencedTx;

/// Reserved sentinel selector (`0xffffffff`) used under
/// [`ShortCalldataPolicy::EnforceCatchAllOnShortCalldata`] so declaring transactions
/// that invoke `< 4`-byte `receive()` / `fallback()` frames on an opinionated contract
/// with a catch-all (`AllOtherSelectors`) clause must explicitly declare and score the
/// catch-all interaction in `U_A(t) = min { ... }`.
pub const SHORT_CALLDATA_SENTINEL: MethodId = MethodId::from_u32(0xFFFF_FFFF);

/// Policy governing non-static EVM call frames with `calldata.len() < 4` targeting an
/// opinionated application.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShortCalldataPolicy {
    /// MIP 605 §3.4.1 verbatim: frames with `< 4` bytes of calldata have "no method" and
    /// bypass the §3.4.2 protocol method check, even when the target application registered
    /// an `AllOtherSelectors` (`AnyMethod`) catch-all clause.
    #[default]
    BypassPerMip605,
    /// Proposed mitigation: when an opinionated application has an `AllOtherSelectors`
    /// catch-all clause, non-static `< 4`-byte frames must declare
    /// [`SHORT_CALLDATA_SENTINEL`] for that application (forcing `U_A(t) = min { ... }` to
    /// include the catch-all score) or the frame reverts before running code.
    EnforceCatchAllOnShortCalldata,
}

/// Simulated EVM call frame executed during a transaction (`CALL`, `DELEGATECALL`, `STATICCALL`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionFrame {
    /// Executing account (`ADDRESS`) of the frame.
    pub target: AppId,
    /// `true` for `STATICCALL` frames (which MIP 605 §3.4.1 exempts from interaction checks).
    pub is_static: bool,
    /// Raw frame calldata (`0..4` bytes triggers `receive()` / short `fallback()`).
    pub calldata: Vec<u8>,
    /// Optional application-level `DECLAREDPARAM` lower-bound check (§3.4.3), e.g., minimum
    /// fee/bid/freshness parameter required given current on-chain state at execution time.
    pub required_min_param: Option<u64>,
}

impl ExecutionFrame {
    /// Builds a standard 4-byte-selector non-static call frame.
    pub fn call_selector(
        target: AppId,
        selector: MethodId,
        required_min_param: Option<u64>,
    ) -> Self {
        Self {
            target,
            is_static: false,
            calldata: selector.as_bytes().to_vec(),
            required_min_param,
        }
    }

    /// Builds a non-static `< 4`-byte calldata frame (e.g., `0`-byte `receive()` or `1..=3`-byte
    /// compact-opcode `fallback()`).
    pub fn call_short(target: AppId, short_bytes: &[u8]) -> Self {
        Self {
            target,
            is_static: false,
            calldata: short_bytes.to_vec(),
            required_min_param: None,
        }
    }
}

/// Result of checking one runtime [`ExecutionFrame`] against a transaction's signed
/// `interaction_list` and `registry`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameCheckOutcome {
    /// Frame is permitted (wildcard tx, static call, unopinionated app, or unranked selector).
    Allowed,
    /// Frame is permitted and `DECLAREDPARAM` (§3.4.3) exposes the declared parameter `v`.
    AllowedWithDeclaredParam { declared_param: u64 },
    /// Frame had `< 4` bytes of calldata and bypassed §3.4.2 under [`ShortCalldataPolicy::BypassPerMip605`].
    AllowedShortCalldataBypass,
    /// Frame reverted immediately before executing code because `method_id` is ranked by
    /// `app_id` and was omitted from `tx.interactions` (MIP 605 §3.4.2).
    RevertedUndeclaredMethod { app_id: AppId, method_id: MethodId },
    /// Frame reverted under [`ShortCalldataPolicy::EnforceCatchAllOnShortCalldata`] because
    /// `< 4`-byte calldata targeted an app with a catch-all clause without declaring
    /// [`SHORT_CALLDATA_SENTINEL`].
    RevertedShortCalldataUndeclared { app_id: AppId, calldata_len: usize },
    /// Application reverted after inspecting `DECLAREDPARAM` (§3.4.3) against live state.
    RevertedDeclaredParamViolation {
        app_id: AppId,
        method_id: MethodId,
        declared_param: u64,
        required_min_param: u64,
    },
}

impl FrameCheckOutcome {
    pub const fn is_revert(&self) -> bool {
        matches!(
            self,
            Self::RevertedUndeclaredMethod { .. }
                | Self::RevertedShortCalldataUndeclared { .. }
                | Self::RevertedDeclaredParamViolation { .. }
        )
    }
}

/// Checks a single runtime [`ExecutionFrame`] of `tx` against `registry` under `short_policy`.
pub fn check_execution_frame(
    registry: &PreferenceRegistry,
    tx: &SequencedTx,
    frame: &ExecutionFrame,
    short_policy: ShortCalldataPolicy,
) -> FrameCheckOutcome {
    if frame.is_static || matches!(tx.interactions, InteractionDeclaration::Wildcard) {
        return FrameCheckOutcome::Allowed;
    }

    let Some(prefs) = registry.get(&frame.target) else {
        return FrameCheckOutcome::Allowed;
    };

    if frame.calldata.len() < 4 {
        return match short_policy {
            ShortCalldataPolicy::BypassPerMip605 => FrameCheckOutcome::AllowedShortCalldataBypass,
            ShortCalldataPolicy::EnforceCatchAllOnShortCalldata => {
                if !prefs.has_catch_all_clause() {
                    return FrameCheckOutcome::Allowed;
                }
                let declared = tx.interactions.entry(&frame.target).and_then(|e| {
                    e.methods
                        .iter()
                        .find(|m| m.method_id == SHORT_CALLDATA_SENTINEL)
                });
                match declared {
                    Some(dm) => FrameCheckOutcome::AllowedWithDeclaredParam {
                        declared_param: dm.param.0,
                    },
                    None => FrameCheckOutcome::RevertedShortCalldataUndeclared {
                        app_id: frame.target.clone(),
                        calldata_len: frame.calldata.len(),
                    },
                }
            }
        };
    }

    let selector = MethodId::from_bytes([
        frame.calldata[0],
        frame.calldata[1],
        frame.calldata[2],
        frame.calldata[3],
    ]);

    if !prefs.ranks_method(&selector) {
        return FrameCheckOutcome::Allowed;
    }

    let declared_method = tx
        .interactions
        .entry(&frame.target)
        .and_then(|e| e.methods.iter().find(|m| m.method_id == selector));

    let Some(dm) = declared_method else {
        return FrameCheckOutcome::RevertedUndeclaredMethod {
            app_id: frame.target.clone(),
            method_id: selector,
        };
    };

    if let Some(req) = frame.required_min_param
        && dm.param.0 < req
    {
        return FrameCheckOutcome::RevertedDeclaredParamViolation {
            app_id: frame.target.clone(),
            method_id: selector,
            declared_param: dm.param.0,
            required_min_param: req,
        };
    }

    FrameCheckOutcome::AllowedWithDeclaredParam {
        declared_param: dm.param.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interaction::{AppInteraction, DeclaredMethod};
    use crate::primitives::{PriorityFee, SenderId, TxId};
    use crate::scoring::{AppPreferences, MethodMatcher, ScoringClause};
    use crate::tx::DemotionGuardrail;

    #[test]
    fn short_calldata_bypasses_mip605_and_reverts_under_hardened_policy() -> crate::ApesResult<()> {
        let app_a = AppId::from_u64(0xa1);
        let cancel = MethodId::from_u32(0x1111_1111);
        let swap = MethodId::from_u32(0x2222_2222);

        let mut reg = PreferenceRegistry::new();
        reg.register(AppPreferences::new(
            app_a.clone(),
            1_000,
            vec![
                ScoringClause::linear(MethodMatcher::Exact(cancel.clone()), 0, 1_000_000),
                ScoringClause::linear(MethodMatcher::AnyMethod, 0, 0),
            ],
        ))?;

        // Transaction declares ONLY `cancel` (+1,000,000), omitting `swap` and sentinel.
        let tx = SequencedTx {
            tx_id: TxId::from_u64(1),
            tx_index: 0,
            sender: SenderId::from_u64(1),
            nonce: None,
            priority_fee: PriorityFee(1),
            interactions: InteractionDeclaration::Declared(vec![AppInteraction {
                app_id: app_a.clone(),
                methods: vec![DeclaredMethod::new(cancel, 0)],
            }]),
            guardrail: DemotionGuardrail::default(),
        };

        // Calling undeclared 4-byte `swap` reverts under §3.4.2.
        let swap_frame = ExecutionFrame::call_selector(app_a.clone(), swap, None);
        assert!(
            check_execution_frame(&reg, &tx, &swap_frame, ShortCalldataPolicy::BypassPerMip605)
                .is_revert()
        );

        // Calling a 3-byte compact `fallback()` frame BYPASSES §3.4.2 under MIP 605!
        let short_frame = ExecutionFrame::call_short(app_a, &[0x01, 0x02, 0x03]);
        assert_eq!(
            check_execution_frame(
                &reg,
                &tx,
                &short_frame,
                ShortCalldataPolicy::BypassPerMip605
            ),
            FrameCheckOutcome::AllowedShortCalldataBypass
        );

        // Under the hardened policy, the undeclared `< 4`-byte frame reverts cleanly.
        assert!(
            check_execution_frame(
                &reg,
                &tx,
                &short_frame,
                ShortCalldataPolicy::EnforceCatchAllOnShortCalldata
            )
            .is_revert()
        );
        Ok(())
    }
}
