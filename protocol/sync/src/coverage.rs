//! Coverage declarations used to qualify event delivery.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PdsEventAuthScope {
    PublicSync {
        capability_identity: String,
        declaration_revision: u64,
    },
    AuthenticatedAccount {
        did: String,
        capability_identity: String,
        revocation_observation_revision: u64,
    },
}

impl PdsEventAuthScope {
    pub fn binding_identity(&self) -> String {
        match self {
            Self::PublicSync {
                capability_identity,
                declaration_revision,
            } => format!("public:{capability_identity}:{declaration_revision}"),
            Self::AuthenticatedAccount {
                did,
                capability_identity,
                revocation_observation_revision,
            } => format!("account:{did}:{capability_identity}:{revocation_observation_revision}"),
        }
    }

    pub fn capability_identity(&self) -> &str {
        match self {
            Self::PublicSync {
                capability_identity,
                ..
            }
            | Self::AuthenticatedAccount {
                capability_identity,
                ..
            } => capability_identity,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsEventCoverage {
    source_identity: String,
    generation_identity: String,
    repository_set: Vec<String>,
    event_kind_set: Vec<String>,
    auth_scope: PdsEventAuthScope,
    retention_window: u64,
    measurement_revision: u64,
}

impl PdsEventCoverage {
    pub fn new(
        source_identity: String,
        generation_identity: String,
        mut repository_set: Vec<String>,
        mut event_kind_set: Vec<String>,
        auth_scope: PdsEventAuthScope,
        retention_window: u64,
        measurement_revision: u64,
    ) -> Result<Self, crate::PdsEventFailure> {
        if source_identity.is_empty()
            || generation_identity.is_empty()
            || repository_set.is_empty()
            || event_kind_set.is_empty()
            || retention_window == 0
        {
            return Err(crate::PdsEventFailure::CoverageMismatch);
        }
        repository_set.sort();
        repository_set.dedup();
        event_kind_set.sort();
        event_kind_set.dedup();
        Ok(Self {
            source_identity,
            generation_identity,
            repository_set,
            event_kind_set,
            auth_scope,
            retention_window,
            measurement_revision,
        })
    }

    pub fn identity(&self) -> Result<String, crate::PdsEventFailure> {
        crate::event_identity::hash_parts(&[
            "pds-event-coverage-v1",
            &self.source_identity,
            &self.generation_identity,
            &self.repository_set.join("\u{1f}"),
            &self.event_kind_set.join("\u{1f}"),
            &self.auth_scope.binding_identity(),
            &self.retention_window.to_string(),
            &self.measurement_revision.to_string(),
        ])
    }

    pub fn generation_identity(&self) -> &str {
        &self.generation_identity
    }

    pub fn measurement_revision(&self) -> u64 {
        self.measurement_revision
    }

    pub fn auth_scope(&self) -> &PdsEventAuthScope {
        &self.auth_scope
    }

    pub fn repositories(&self) -> &[String] {
        &self.repository_set
    }
}
