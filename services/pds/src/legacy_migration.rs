use std::path::Path;
use std::sync::Arc;

use crate::signing::document_signing_key;
use neco_atproto_core::Did;
use neco_atproto_identity::resolver::IdentityResolver;

use crate::persistent_state::{atomic_write, PdsPersistentState, PDS_SCHEMA_VERSION};
use crate::signing::{identity_document_revision, RepositoryAuthorityReceipt, RepositoryKeyPort};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyMigrationFailure {
    Io(String),
    Decode(String),
    NotVersionOne,
    DidObservation(String),
    Identity(neco_atproto_identity::failure::IdentityFailure),
    RepositoryKeyMismatch(String),
    InvalidMigratedState(String),
    Hash(crate::content_hash::ContentHashFailure),
}

impl core::fmt::Display for LegacyMigrationFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for LegacyMigrationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Identity(cause) => Some(cause),
            Self::Hash(cause) => Some(cause),
            _ => None,
        }
    }
}

pub fn migrate_v1_with_observed_authority(
    directory: impl AsRef<Path>,
    key_port: Arc<dyn RepositoryKeyPort>,
    resolver: Arc<std::sync::Mutex<dyn IdentityResolver + Send>>,
) -> Result<(), LegacyMigrationFailure> {
    let directory = directory.as_ref();
    let state_path = directory.join("pds-state.json");
    let bytes = std::fs::read(&state_path)
        .map_err(|error| LegacyMigrationFailure::Io(error.to_string()))?;
    let mut value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?;
    if value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        return Err(LegacyMigrationFailure::NotVersionOne);
    }
    let accounts = value
        .get_mut("accounts")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| LegacyMigrationFailure::Decode("accounts are absent".to_owned()))?;
    let mut key_references = serde_json::Map::new();
    let mut receipts = serde_json::Map::new();
    for (did_text, encoded) in accounts.iter_mut() {
        let did = Did::new(did_text.clone())
            .map_err(|_| LegacyMigrationFailure::Decode(format!("invalid DID: {did_text}")))?;
        let account_bytes: Vec<u8> = serde_json::from_value(encoded.clone())
            .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?;
        let mut account: serde_json::Value = serde_json::from_slice(&account_bytes)
            .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?;
        let account_object = account
            .as_object_mut()
            .ok_or_else(|| LegacyMigrationFailure::Decode("account is not an object".to_owned()))?;
        account_object.insert("hosted".to_owned(), serde_json::Value::Bool(true));
        account_object.insert(
            "lifecycle".to_owned(),
            serde_json::Value::String("EmbeddedPdsActive".to_owned()),
        );
        account_object.insert("lifecycleRevision".to_owned(), 1_u64.into());

        let document = resolver
            .lock()
            .map_err(|_| {
                LegacyMigrationFailure::DidObservation(format!(
                    "{did_text}: identity resolver mutex poisoned"
                ))
            })?
            .resolve_did(&did)
            .map_err(LegacyMigrationFailure::Identity)?;
        if document.id().as_str() != did_text.as_str() {
            return Err(LegacyMigrationFailure::DidObservation(did_text.clone()));
        }
        let endpoint = document
            .pds_endpoint()
            .map_err(|cause| LegacyMigrationFailure::Identity(cause.clone()))?
            .ok_or_else(|| LegacyMigrationFailure::DidObservation(did_text.clone()))?;
        account_object.insert(
            "availability".to_owned(),
            serde_json::to_value(
                crate::account::AccountAvailability::from_wire(&did, endpoint, true, None, 1)
                    .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?,
            )
            .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?,
        );
        *encoded = serde_json::to_value(
            serde_json::to_vec(&account)
                .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?,
        )
        .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?;
        let did_key =
            document_signing_key(document.raw()).map_err(LegacyMigrationFailure::Identity)?;
        let public = key_port
            .public_key(&did)
            .map_err(|_| LegacyMigrationFailure::RepositoryKeyMismatch(did_text.clone()))?;
        if public.did_key() != did_key {
            return Err(LegacyMigrationFailure::RepositoryKeyMismatch(
                did_text.clone(),
            ));
        }
        let revision =
            identity_document_revision(document.raw()).map_err(LegacyMigrationFailure::Hash)?;
        let key_identity = public.identity().map_err(LegacyMigrationFailure::Hash)?;
        let receipt = RepositoryAuthorityReceipt {
            did: did.clone(),
            key_identity: key_identity.clone(),
            did_key,
            did_document_revision: revision.clone(),
            did_document_cid: revision,
            account_observation_revision: 1,
            lifecycle_revision: 1,
        };
        key_references.insert(did_text.clone(), serde_json::Value::String(key_identity));
        receipts.insert(
            did_text.clone(),
            serde_json::to_value(
                receipt
                    .encode()
                    .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?,
            )
            .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?,
        );
    }
    let object = value
        .as_object_mut()
        .ok_or_else(|| LegacyMigrationFailure::Decode("state is not an object".to_owned()))?;
    object.insert("schema_version".to_owned(), PDS_SCHEMA_VERSION.into());
    object.insert(
        "pending_plc_geneses".to_owned(),
        serde_json::Value::Object(serde_json::Map::new()),
    );
    object.insert(
        "signing_key_references".to_owned(),
        serde_json::Value::Object(key_references),
    );
    object.insert(
        "did_document_receipts".to_owned(),
        serde_json::Value::Object(receipts),
    );
    let state: PdsPersistentState = serde_json::from_value(value)
        .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?;
    state
        .validate()
        .map_err(|error| LegacyMigrationFailure::InvalidMigratedState(error.to_string()))?;
    let output = serde_json::to_vec(&state)
        .map_err(|error| LegacyMigrationFailure::Decode(error.to_string()))?;
    atomic_write(directory, "pds-state.json", &output)
        .map_err(|error| LegacyMigrationFailure::Io(error.to_string()))?;
    Ok(())
}
