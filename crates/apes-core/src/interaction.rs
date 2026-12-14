//! Static APES `interaction_list` declarations.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{ApesError, ApesResult};
use crate::primitives::{AppId, MethodId, ScoreParam, TxId};

/// A method selector declared on an opinionated application, with its optional parameter `v`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredMethod {
    pub method_id: MethodId,
    /// Parameter `v` used by the app's scoring clause. Zero when omitted.
    #[serde(default)]
    pub param: ScoreParam,
}

impl DeclaredMethod {
    pub fn new(method_id: MethodId, param: u64) -> Self {
        Self {
            method_id,
            param: ScoreParam(param),
        }
    }
}

/// One `interaction_list` entry: an opinionated application and the methods the tx may call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInteraction {
    pub app_id: AppId,
    pub methods: Vec<DeclaredMethod>,
}

/// How a transaction relates to opinionated applications.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OpinionScope {
    /// Declared an empty interaction list: touches no opinionated application.
    Unopinionated,
    /// Declared exactly one opinionated application.
    SingleOpinion,
    /// Declared two or more opinionated applications.
    MultiOpinion { app_count: usize },
    /// Legacy/wildcard transaction; ordered after all declaring transactions.
    Wildcard,
}

/// The signed `interaction_list` field of a transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InteractionDeclaration {
    /// Explicit static declaration of opinionated applications and methods.
    Declared(Vec<AppInteraction>),
    /// Legacy transaction or explicit wildcard.
    Wildcard,
}

impl Default for InteractionDeclaration {
    fn default() -> Self {
        Self::Declared(Vec::new())
    }
}

impl InteractionDeclaration {
    /// Classifies the declaration's opinion scope.
    pub fn scope(&self) -> OpinionScope {
        match self {
            Self::Wildcard => OpinionScope::Wildcard,
            Self::Declared(apps) => match apps.len() {
                0 => OpinionScope::Unopinionated,
                1 => OpinionScope::SingleOpinion,
                n => OpinionScope::MultiOpinion { app_count: n },
            },
        }
    }

    /// Declared entries, or an empty slice for wildcard transactions.
    pub fn entries(&self) -> &[AppInteraction] {
        match self {
            Self::Declared(apps) => apps,
            Self::Wildcard => &[],
        }
    }

    /// Returns the entry for `app_id`, if declared.
    pub fn entry(&self, app_id: &AppId) -> Option<&AppInteraction> {
        self.entries().iter().find(|e| &e.app_id == app_id)
    }

    /// Rejects duplicate applications, empty method lists, and duplicate methods per app.
    pub fn validate_structure(&self, tx_id: &TxId) -> ApesResult<()> {
        let mut seen_apps: BTreeSet<&AppId> = BTreeSet::new();
        for entry in self.entries() {
            if !seen_apps.insert(&entry.app_id) {
                return Err(ApesError::DuplicateAppDeclaration {
                    tx_id: tx_id.clone(),
                    app_id: entry.app_id.clone(),
                });
            }
            if entry.methods.is_empty() {
                return Err(ApesError::EmptyMethodList {
                    tx_id: tx_id.clone(),
                    app_id: entry.app_id.clone(),
                });
            }
            let mut seen_methods: BTreeSet<&MethodId> = BTreeSet::new();
            for m in &entry.methods {
                if !seen_methods.insert(&m.method_id) {
                    return Err(ApesError::DuplicateMethodDeclaration {
                        tx_id: tx_id.clone(),
                        app_id: entry.app_id.clone(),
                        method_id: m.method_id.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(app: u64, methods: &[u32]) -> AppInteraction {
        AppInteraction {
            app_id: AppId::from_u64(app),
            methods: methods
                .iter()
                .map(|&m| DeclaredMethod::new(MethodId::from_u32(m), 0))
                .collect(),
        }
    }

    #[test]
    fn scope_classification() {
        assert_eq!(
            InteractionDeclaration::Wildcard.scope(),
            OpinionScope::Wildcard
        );
        assert_eq!(
            InteractionDeclaration::default().scope(),
            OpinionScope::Unopinionated
        );
        assert_eq!(
            InteractionDeclaration::Declared(vec![entry(1, &[1])]).scope(),
            OpinionScope::SingleOpinion
        );
        assert_eq!(
            InteractionDeclaration::Declared(vec![entry(1, &[1]), entry(2, &[1]), entry(3, &[1])])
                .scope(),
            OpinionScope::MultiOpinion { app_count: 3 }
        );
    }

    #[test]
    fn validation_accepts_well_formed() {
        let d = InteractionDeclaration::Declared(vec![entry(1, &[1, 2]), entry(2, &[1])]);
        assert_eq!(d.validate_structure(&TxId::from_u64(0)), Ok(()));
        assert_eq!(
            InteractionDeclaration::Wildcard.validate_structure(&TxId::from_u64(0)),
            Ok(())
        );
    }

    #[test]
    fn validation_rejects_duplicate_app() {
        let d = InteractionDeclaration::Declared(vec![entry(1, &[1]), entry(1, &[2])]);
        assert!(matches!(
            d.validate_structure(&TxId::from_u64(9)),
            Err(ApesError::DuplicateAppDeclaration { .. })
        ));
    }

    #[test]
    fn validation_rejects_empty_methods() {
        let d = InteractionDeclaration::Declared(vec![entry(1, &[])]);
        assert!(matches!(
            d.validate_structure(&TxId::from_u64(9)),
            Err(ApesError::EmptyMethodList { .. })
        ));
    }

    #[test]
    fn validation_rejects_duplicate_method() {
        let d = InteractionDeclaration::Declared(vec![entry(1, &[7, 7])]);
        assert!(matches!(
            d.validate_structure(&TxId::from_u64(9)),
            Err(ApesError::DuplicateMethodDeclaration { .. })
        ));
    }
}
