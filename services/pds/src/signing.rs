use neco_atproto_server_core::json::JsonValueExt;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use neco_atproto_core::Did;
use neco_atproto_identity::did_key::{encode_did_key, parse_did_key, KeyAlgorithm};
use neco_atproto_identity::document::decode_did_document;
use neco_atproto_identity::resolver::IdentityResolver;
use neco_atproto_identity::types::SourceKind;
use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner, VerifiedUnsignedCommit};
use neco_atproto_repo::commit_verify::{verify_commit_signature, SigningKey};
use neco_atproto_repo::CommitData;
use serde::{Deserialize, Serialize};
use serde_json::Value as IdentityJsonValue;

use crate::api::{atomic_write, restrict_owner_only};
use crate::content_hash::{cid_multibase, sha256_hex, ContentHashFailure};

static KEY_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepositorySigningFailure {
    BearerDidMismatch,
    RepositoryDidMismatch,
    AccountNotHosted,
    AccountAuthorizationDenied,
    LifecycleInactive,
    DidDocumentMismatch,
    KeyMismatch,
    StaleCapability,
    KeyUnavailable,
    ExternalPortFailure(String),
    InvalidKey,
    InvalidSignature,
    Identity(neco_atproto_identity::failure::IdentityFailure),
    FileSecurity(String),
    Hash(ContentHashFailure),
}

impl core::fmt::Display for RepositorySigningFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for RepositorySigningFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Identity(cause) => Some(cause),
            Self::Hash(cause) => Some(cause),
            _ => None,
        }
    }
}

impl From<ContentHashFailure> for RepositorySigningFailure {
    fn from(cause: ContentHashFailure) -> Self {
        Self::Hash(cause)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryLifecycleState {
    EmbeddedPdsInactive,
    EmbeddedPdsActive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountAuthorityInput {
    pub did: Did,
    pub hosted: bool,
    pub availability: crate::account::AccountAvailability,
    pub lifecycle: RepositoryLifecycleState,
    pub lifecycle_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DidAuthorityKind {
    PlcOperationChain,
    SelfControlledDocument,
}

impl DidAuthorityKind {
    pub(crate) fn for_did(did: &Did) -> Self {
        if did.as_str().starts_with("did:plc:") {
            Self::PlcOperationChain
        } else {
            Self::SelfControlledDocument
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::PlcOperationChain => "plc-operation-chain",
            Self::SelfControlledDocument => "self-controlled-document",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DidAuthorityInput {
    pub did: Did,
    pub pds_endpoint: String,
    pub document_revision: String,
    pub document_raw: IdentityJsonValue,
    pub resolver_source_identity: String,
    pub resolver_source_version: u64,
    pub authority_kind: DidAuthorityKind,
    pub observation_source: String,
}

pub(crate) trait RepositoryAuthorityPort: Send + Sync {
    fn account_authority(
        &self,
        did: &Did,
    ) -> Result<AccountAuthorityInput, RepositorySigningFailure>;

    fn did_authority(&self, did: &Did) -> Result<DidAuthorityInput, RepositorySigningFailure>;

    fn session_capability_active(
        &self,
        did: &Did,
        capability_identity: &str,
    ) -> Result<bool, RepositorySigningFailure>;
}

#[derive(Clone)]
pub(crate) struct PersistentRepositoryAuthorityPort {
    store: crate::store_adapter::PdsStoreAdapter,
    resolver: Arc<std::sync::Mutex<dyn IdentityResolver + Send>>,
}

impl PersistentRepositoryAuthorityPort {
    pub(crate) fn new(
        store: crate::store_adapter::PdsStoreAdapter,
        resolver: Arc<std::sync::Mutex<dyn IdentityResolver + Send>>,
    ) -> Self {
        Self { store, resolver }
    }

    fn account_bytes(&self, did: &Did) -> Result<Vec<u8>, RepositorySigningFailure> {
        self.store
            .get_account_by_did(did.as_str())
            .map_err(|error| RepositorySigningFailure::ExternalPortFailure(error.to_string()))?
            .ok_or(RepositorySigningFailure::AccountNotHosted)
    }

    pub(crate) fn decode_account(
        bytes: &[u8],
    ) -> Result<AccountAuthorityInput, RepositorySigningFailure> {
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|error| RepositorySigningFailure::ExternalPortFailure(error.to_string()))?;
        let observed_did = json_required_string(&value, "did")?;
        Ok(AccountAuthorityInput {
            did: Did::new(observed_did)
                .map_err(|_| RepositorySigningFailure::RepositoryDidMismatch)?,
            hosted: json_required_bool(&value, "hosted")?,
            availability: serde_json::from_value(
                value
                    .get("availability")
                    .cloned()
                    .ok_or(RepositorySigningFailure::AccountNotHosted)?,
            )
            .map_err(|_| RepositorySigningFailure::AccountNotHosted)?,
            lifecycle: match json_required_string(&value, "lifecycle")?.as_str() {
                "EmbeddedPdsInactive" => RepositoryLifecycleState::EmbeddedPdsInactive,
                "EmbeddedPdsActive" => RepositoryLifecycleState::EmbeddedPdsActive,
                _ => return Err(RepositorySigningFailure::LifecycleInactive),
            },
            lifecycle_revision: json_required_u64(&value, "lifecycleRevision")?,
        })
    }

    fn account(&self, did: &Did) -> Result<AccountAuthorityInput, RepositorySigningFailure> {
        let bytes = self.account_bytes(did)?;
        Self::decode_account(&bytes)
    }
}

impl RepositoryAuthorityPort for PersistentRepositoryAuthorityPort {
    fn account_authority(
        &self,
        did: &Did,
    ) -> Result<AccountAuthorityInput, RepositorySigningFailure> {
        self.account(did)
    }

    fn did_authority(&self, did: &Did) -> Result<DidAuthorityInput, RepositorySigningFailure> {
        let document = self
            .resolver
            .lock()
            .map_err(|_| {
                RepositorySigningFailure::ExternalPortFailure(
                    "identity resolver mutex poisoned".to_owned(),
                )
            })?
            .resolve_did(did)
            .map_err(RepositorySigningFailure::Identity)?;
        if document.id().as_str() != did.as_str() {
            return Err(RepositorySigningFailure::DidDocumentMismatch);
        }
        let document_raw = document.raw().clone();
        let document_revision =
            identity_document_revision(&document_raw).map_err(RepositorySigningFailure::Hash)?;
        Ok(DidAuthorityInput {
            did: did.clone(),
            pds_endpoint: document
                .pds_endpoint()
                .map_err(|cause| RepositorySigningFailure::Identity(cause.clone()))?
                .ok_or(RepositorySigningFailure::DidDocumentMismatch)?
                .to_owned(),
            document_revision,
            document_raw,
            resolver_source_identity: "pds.identity-resolver".to_owned(),
            resolver_source_version: 1,
            authority_kind: DidAuthorityKind::for_did(did),
            observation_source: format!("identity-resolver:{}", did.as_str()),
        })
    }

    fn session_capability_active(
        &self,
        did: &Did,
        capability_identity: &str,
    ) -> Result<bool, RepositorySigningFailure> {
        let metadata = self
            .store
            .metadata_store()
            .map_err(|error| RepositorySigningFailure::ExternalPortFailure(error.to_string()))?;
        if let Some(active) = crate::oauth::service::is_oauth_capability_active(
            metadata.as_ref(),
            did.as_str(),
            capability_identity,
            crate::api::pds_current_timestamp(),
        )
        .map_err(|error| RepositorySigningFailure::ExternalPortFailure(error.to_string()))?
        {
            return Ok(active);
        }
        let Some(bytes) = self
            .store
            .get_session(capability_identity)
            .map_err(|error| RepositorySigningFailure::ExternalPortFailure(error.to_string()))?
        else {
            return Ok(false);
        };
        let value = crate::contracts::parse_exact_json_bytes(&bytes)
            .map_err(|_| RepositorySigningFailure::AccountAuthorizationDenied)?;
        Ok(value
            .get("did")
            .and_then(necoherence::exact_json::JsonValue::as_str)
            == Some(did.as_str()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryPublicKey {
    key: neco_atproto_identity::did_key::ParsedDidKey,
}

impl RepositoryPublicKey {
    pub fn new(
        algorithm: KeyAlgorithm,
        bytes: &[u8; 33],
    ) -> Result<Self, neco_atproto_identity::failure::IdentityFailure> {
        Ok(Self {
            key: neco_atproto_identity::did_key::ParsedDidKey::new(algorithm, bytes)?,
        })
    }

    pub fn key(&self) -> &neco_atproto_identity::did_key::ParsedDidKey {
        &self.key
    }

    pub(crate) fn from_did_key_for_state(did_key: &str) -> Result<Self, RepositorySigningFailure> {
        let key = parse_did_key(did_key).map_err(RepositorySigningFailure::Identity)?;
        Ok(Self { key })
    }

    pub fn did_key(&self) -> String {
        encode_did_key(&self.key)
    }

    pub fn identity(&self) -> Result<String, ContentHashFailure> {
        sha256_hex(self.did_key().as_bytes())
    }

    fn verification_key(&self) -> Result<SigningKey, RepositorySigningFailure> {
        match self.key.algorithm() {
            KeyAlgorithm::Secp256k1 => {
                neco_secp::PublicKey::from_sec1_bytes(self.key.compressed_public_key())
                    .map(SigningKey::K256)
                    .map_err(|_| RepositorySigningFailure::InvalidKey)
            }
            KeyAlgorithm::P256 => {
                neco_p256::PublicKey::from_sec1_bytes(self.key.compressed_public_key())
                    .map(SigningKey::P256)
                    .map_err(|_| RepositorySigningFailure::InvalidKey)
            }
        }
    }
}

pub trait RepositoryKeyPort: Send + Sync {
    fn prepare_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure>;

    fn validate_prepared_key(
        &self,
        prepared: &PreparedRepositoryKey,
    ) -> Result<(), RepositorySigningFailure> {
        if prepared.preparation_identity().is_empty() {
            return Err(RepositorySigningFailure::InvalidKey);
        }
        Ok(())
    }

    fn bind_prepared_key(
        &self,
        prepared: &PreparedRepositoryKey,
        did: &Did,
    ) -> Result<BoundRepositoryKey, RepositorySigningFailure>;

    fn discard_prepared_key(
        &self,
        prepared: &PreparedRepositoryKey,
    ) -> Result<(), RepositorySigningFailure>;

    fn unbind_key(&self, did: &Did, key_identity: &str) -> Result<(), RepositorySigningFailure>;

    fn public_key(&self, did: &Did) -> Result<RepositoryPublicKey, RepositorySigningFailure>;

    fn sign(
        &self,
        did: &Did,
        unsigned_commit: &VerifiedUnsignedCommit,
    ) -> Result<[u8; 64], RepositorySigningFailure>;

    fn sign_prehash(
        &self,
        did: &Did,
        prehash: [u8; 32],
    ) -> Result<[u8; 64], RepositorySigningFailure> {
        let _ = (did, prehash);
        Err(RepositorySigningFailure::InvalidSignature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRepositoryKey {
    preparation_identity: String,
    public_key: RepositoryPublicKey,
}

impl PreparedRepositoryKey {
    pub fn from_port(
        preparation_identity: impl Into<String>,
        public_key: RepositoryPublicKey,
    ) -> Result<Self, RepositorySigningFailure> {
        let preparation_identity = preparation_identity.into();
        if preparation_identity.is_empty() {
            return Err(RepositorySigningFailure::InvalidKey);
        }
        Ok(Self {
            preparation_identity,
            public_key,
        })
    }

    pub fn preparation_identity(&self) -> &str {
        &self.preparation_identity
    }

    pub fn public_key(&self) -> &RepositoryPublicKey {
        &self.public_key
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundRepositoryKey {
    pub did: Did,
    pub key_identity: String,
    pub public_key: RepositoryPublicKey,
}

#[derive(Debug, Clone)]
pub struct FileRepositoryKeyPort {
    directory: PathBuf,
}

impl FileRepositoryKeyPort {
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, RepositorySigningFailure> {
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory)
            .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))?;
        ensure_directory_owner_only(&directory)?;
        let prepared = directory.join("prepared");
        fs::create_dir_all(&prepared)
            .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))?;
        ensure_directory_owner_only(&prepared)?;
        Ok(Self { directory })
    }

    pub fn provision_k256(
        &self,
        did: &Did,
    ) -> Result<RepositoryPublicKey, RepositorySigningFailure> {
        let path = self.key_path(did)?;
        if path.exists() {
            return self.public_key(did);
        }
        let prepared = self.prepare_key()?;
        match self.bind_prepared_key(&prepared, did) {
            Ok(bound) => Ok(bound.public_key),
            Err(error) => {
                let _ = self.discard_prepared_key(&prepared);
                Err(error)
            }
        }
    }

    fn create_prepared_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
        let secret =
            neco_secp::SecretKey::generate().map_err(|_| RepositorySigningFailure::InvalidKey)?;
        let bytes = secret.to_bytes();
        let preparation_identity = format!(
            "{}-{}",
            std::process::id(),
            KEY_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let prepared_path = self.prepared_key_path(&preparation_identity);
        atomic_write(&prepared_path, &bytes)
            .and_then(|()| restrict_owner_only(&prepared_path))
            .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))?;
        sync_directory(
            prepared_path
                .parent()
                .ok_or_else(|| RepositorySigningFailure::FileSecurity("prepared parent".into()))?,
        )?;
        let public = secret
            .public_key()
            .map_err(|_| RepositorySigningFailure::InvalidKey)?;
        PreparedRepositoryKey::from_port(
            preparation_identity,
            RepositoryPublicKey::new(
                neco_atproto_identity::did_key::KeyAlgorithm::Secp256k1,
                &(public.to_sec1_bytes()),
            )
            .map_err(RepositorySigningFailure::Identity)?,
        )
    }

    fn key_path(&self, did: &Did) -> Result<PathBuf, RepositorySigningFailure> {
        let did_digest =
            sha256_hex(did.as_str().as_bytes()).map_err(RepositorySigningFailure::Hash)?;
        Ok(self.directory.join(format!("{did_digest}.k256")))
    }

    fn prepared_key_path(&self, preparation_identity: &str) -> PathBuf {
        self.directory
            .join("prepared")
            .join(format!("{preparation_identity}.k256"))
    }

    fn read_secret(&self, did: &Did) -> Result<neco_secp::SecretKey, RepositorySigningFailure> {
        self.read_secret_path(&self.key_path(did)?)
    }

    fn read_secret_path(
        &self,
        path: &Path,
    ) -> Result<neco_secp::SecretKey, RepositorySigningFailure> {
        let metadata =
            fs::symlink_metadata(path).map_err(|_| RepositorySigningFailure::KeyUnavailable)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(RepositorySigningFailure::FileSecurity(
                "repository key must be a regular file".to_owned(),
            ));
        }
        ensure_file_owner_only(path, &metadata)?;
        let mut file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))?;
        let secret: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RepositorySigningFailure::InvalidKey)?;
        neco_secp::SecretKey::from_bytes(secret).map_err(|_| RepositorySigningFailure::InvalidKey)
    }
}

impl RepositoryKeyPort for FileRepositoryKeyPort {
    fn prepare_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
        self.create_prepared_key()
    }

    fn validate_prepared_key(
        &self,
        prepared: &PreparedRepositoryKey,
    ) -> Result<(), RepositorySigningFailure> {
        let actual =
            self.read_secret_path(&self.prepared_key_path(prepared.preparation_identity()))?;
        let public = RepositoryPublicKey::new(
            neco_atproto_identity::did_key::KeyAlgorithm::Secp256k1,
            &(actual
                .public_key()
                .map_err(|_| RepositorySigningFailure::InvalidKey)?
                .to_sec1_bytes()),
        )
        .map_err(RepositorySigningFailure::Identity)?;
        if &public != prepared.public_key() {
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        Ok(())
    }

    fn bind_prepared_key(
        &self,
        prepared: &PreparedRepositoryKey,
        did: &Did,
    ) -> Result<BoundRepositoryKey, RepositorySigningFailure> {
        let prepared_path = self.prepared_key_path(prepared.preparation_identity());
        let final_path = self.key_path(did)?;
        if final_path.exists() {
            let public = self.public_key(did)?;
            if &public != prepared.public_key() {
                return Err(RepositorySigningFailure::KeyMismatch);
            }
            return Ok(BoundRepositoryKey {
                did: did.clone(),
                key_identity: public.identity()?,
                public_key: public,
            });
        }
        let actual = self.read_secret_path(&prepared_path)?;
        let public = RepositoryPublicKey::new(
            neco_atproto_identity::did_key::KeyAlgorithm::Secp256k1,
            &(actual
                .public_key()
                .map_err(|_| RepositorySigningFailure::InvalidKey)?
                .to_sec1_bytes()),
        )
        .map_err(RepositorySigningFailure::Identity)?;
        if &public != prepared.public_key() {
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        fs::hard_link(&prepared_path, &final_path)
            .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))?;
        restrict_owner_only(&final_path)
            .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))?;
        sync_file(&final_path)?;
        sync_directory(&self.directory)?;
        Ok(BoundRepositoryKey {
            did: did.clone(),
            key_identity: public.identity()?,
            public_key: public,
        })
    }

    fn discard_prepared_key(
        &self,
        prepared: &PreparedRepositoryKey,
    ) -> Result<(), RepositorySigningFailure> {
        let path = self.prepared_key_path(prepared.preparation_identity());
        match fs::remove_file(path) {
            Ok(()) => sync_directory(&self.directory.join("prepared")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(RepositorySigningFailure::FileSecurity(error.to_string())),
        }
    }

    fn unbind_key(&self, did: &Did, key_identity: &str) -> Result<(), RepositorySigningFailure> {
        let current = self.public_key(did)?;
        if current.identity()? != key_identity {
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        fs::remove_file(self.key_path(did)?)
            .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))?;
        sync_directory(&self.directory)
    }

    fn public_key(&self, did: &Did) -> Result<RepositoryPublicKey, RepositorySigningFailure> {
        let public = self
            .read_secret(did)?
            .public_key()
            .map_err(|_| RepositorySigningFailure::InvalidKey)?;
        let bytes = public.to_sec1_bytes();
        RepositoryPublicKey::new(
            neco_atproto_identity::did_key::KeyAlgorithm::Secp256k1,
            &bytes,
        )
        .map_err(RepositorySigningFailure::Identity)
    }

    fn sign(
        &self,
        did: &Did,
        unsigned_commit: &VerifiedUnsignedCommit,
    ) -> Result<[u8; 64], RepositorySigningFailure> {
        if unsigned_commit.did() != did {
            return Err(RepositorySigningFailure::RepositoryDidMismatch);
        }
        let prehash = unsigned_commit
            .prehash()
            .map_err(|cause| RepositorySigningFailure::Hash(ContentHashFailure::Digest(cause)))?;
        self.read_secret(did)?
            .sign_ecdsa_prehash(prehash)
            .map(|signature| signature.to_bytes())
            .map_err(|_| RepositorySigningFailure::InvalidSignature)
    }

    fn sign_prehash(
        &self,
        did: &Did,
        prehash: [u8; 32],
    ) -> Result<[u8; 64], RepositorySigningFailure> {
        self.read_secret(did)?
            .sign_ecdsa_prehash(prehash)
            .map(|signature| signature.to_bytes())
            .map_err(|_| RepositorySigningFailure::InvalidSignature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositorySigningCapability {
    did: Did,
    key_identity: String,
    did_document_revision: String,
    grant: crate::account::RepositoryWriteGrant,
}

impl RepositorySigningCapability {
    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn key_identity(&self) -> &str {
        &self.key_identity
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryAuthorityReceipt {
    pub(crate) did: Did,
    pub(crate) key_identity: String,
    pub(crate) did_key: String,
    pub(crate) did_document_revision: String,
    pub(crate) did_document_cid: String,
    pub(crate) account_observation_revision: u64,
    pub(crate) lifecycle_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitDidAuthorityReceipt {
    identity: String,
    commit_cid: String,
    did: String,
    signed_commit_bytes_cid: String,
    signature_target_bytes_cid: String,
    did_document_bytes_cid: String,
    did_document_bytes: Vec<u8>,
    did_document_id: String,
    did_document_revision: String,
    pds_endpoint: String,
    authority_kind: String,
    resolver_source_identity: String,
    resolver_source_version: u64,
    observation_source: String,
    authority_observation_identity: String,
    authority: String,
    observed_at_unix_millis: u64,
    verifier_identity: String,
    verifier_version: u64,
    repository_signing_key: String,
    repository_signing_key_identity: String,
}

impl CommitDidAuthorityReceipt {
    fn verified(
        commit_cid: &neco_atproto_core::Cid,
        commit: &CommitData,
        signed_commit_bytes: &[u8],
        authority: &DidAuthorityInput,
        observed_at_unix_millis: u64,
    ) -> Result<Self, RepositorySigningFailure> {
        if commit.did() != &authority.did {
            return Err(RepositorySigningFailure::RepositoryDidMismatch);
        }
        let parsed = neco_atproto_repo::core_cid_to_binary(commit_cid)
            .map_err(|_| RepositorySigningFailure::InvalidSignature)?;
        let computed =
            neco_atproto_repo::cid_bridge::compute_cid(parsed.codec(), signed_commit_bytes)
                .map_err(|cause| RepositorySigningFailure::Hash(ContentHashFailure::Cid(cause)))?;
        if computed != parsed {
            return Err(RepositorySigningFailure::InvalidSignature);
        }
        let decoded = CommitData::decode(signed_commit_bytes)
            .map_err(|_| RepositorySigningFailure::InvalidSignature)?;
        if &decoded != commit
            || decoded
                .signed_bytes()
                .map_err(|_| RepositorySigningFailure::InvalidSignature)?
                != signed_commit_bytes
        {
            return Err(RepositorySigningFailure::InvalidSignature);
        }
        let document = authority.document_raw.clone();
        let repository_signing_key =
            document_signing_key(&document).map_err(RepositorySigningFailure::Identity)?;
        let public = RepositoryPublicKey::from_did_key_for_state(&repository_signing_key)?;
        verify_commit_signature(commit, &public.verification_key()?)
            .map_err(|_| RepositorySigningFailure::InvalidSignature)?;
        let unsigned_bytes = commit
            .unsigned_bytes()
            .map_err(|_| RepositorySigningFailure::InvalidSignature)?;
        let raw_cid = |bytes: &[u8]| {
            cid_multibase(neco_cid::Codec::Raw, bytes).map_err(RepositorySigningFailure::Hash)
        };
        let document_bytes = encode_identity_json(&document);
        if authority.resolver_source_identity.is_empty()
            || authority.resolver_source_version == 0
            || authority.observation_source.is_empty()
            || authority.authority_kind != DidAuthorityKind::for_did(&authority.did)
        {
            return Err(RepositorySigningFailure::DidDocumentMismatch);
        }
        let authority_kind = authority.authority_kind.as_str().to_owned();
        let authority_observation_identity = commit_authority_observation_identity(
            authority.did.as_str(),
            &authority.document_revision,
            &authority.pds_endpoint,
            &authority_kind,
            &authority.resolver_source_identity,
            authority.resolver_source_version,
            &authority.observation_source,
        )?;
        let mut receipt = Self {
            identity: String::new(),
            commit_cid: commit_cid.as_str().to_owned(),
            did: commit.did().as_str().to_owned(),
            signed_commit_bytes_cid: raw_cid(signed_commit_bytes)?,
            signature_target_bytes_cid: raw_cid(&unsigned_bytes)?,
            did_document_bytes_cid: raw_cid(&document_bytes)?,
            did_document_bytes: document_bytes,
            did_document_id: authority.did.as_str().to_owned(),
            did_document_revision: authority.document_revision.clone(),
            pds_endpoint: authority.pds_endpoint.clone(),
            authority_kind: authority_kind.clone(),
            resolver_source_identity: authority.resolver_source_identity.clone(),
            resolver_source_version: authority.resolver_source_version,
            observation_source: authority.observation_source.clone(),
            authority_observation_identity,
            authority: format!("{authority_kind}:{}", authority.pds_endpoint),
            observed_at_unix_millis,
            verifier_identity: "neco-atproto.commit-did-authority".to_owned(),
            verifier_version: 1,
            repository_signing_key,
            repository_signing_key_identity: public.identity()?,
        };
        receipt.identity = receipt.compute_identity()?;
        Ok(receipt)
    }

    fn compute_identity(&self) -> Result<String, RepositorySigningFailure> {
        sha256_hex(
            [
                "commit-did-authority-receipt-v2",
                &self.commit_cid,
                &self.did,
                &self.signed_commit_bytes_cid,
                &self.signature_target_bytes_cid,
                &self.did_document_bytes_cid,
                &self.did_document_id,
                &self.did_document_revision,
                &self.pds_endpoint,
                &self.authority_kind,
                &self.resolver_source_identity,
                &self.resolver_source_version.to_string(),
                &self.observation_source,
                &self.authority_observation_identity,
                &self.authority,
                &self.observed_at_unix_millis.to_string(),
                &self.verifier_identity,
                &self.verifier_version.to_string(),
                &self.repository_signing_key,
                &self.repository_signing_key_identity,
            ]
            .join("\u{1f}")
            .as_bytes(),
        )
        .map_err(RepositorySigningFailure::Hash)
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    pub fn commit_cid(&self) -> &str {
        &self.commit_cid
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    pub(crate) fn validate_preserved(&self) -> Result<(), RepositorySigningFailure> {
        let document_cid = cid_multibase(neco_cid::Codec::Raw, &self.did_document_bytes)
            .map_err(RepositorySigningFailure::Hash)?;
        let document: serde_json::Value = serde_json::from_slice(&self.did_document_bytes)
            .map_err(|_| RepositorySigningFailure::DidDocumentMismatch)?;
        let did = Did::new(&self.did).map_err(|_| RepositorySigningFailure::DidDocumentMismatch)?;
        let decoded = decode_did_document(
            &did,
            &self.did_document_bytes,
            "preserved-authority",
            SourceKind::Plc,
        )
        .map_err(RepositorySigningFailure::Identity)?;
        let document_id = decoded.id().as_str();
        let pds_endpoint = decoded
            .pds_endpoint()
            .map_err(|cause| RepositorySigningFailure::Identity(cause.clone()))?
            .ok_or(RepositorySigningFailure::DidDocumentMismatch)?;
        let observed_key =
            document_signing_key(&document).map_err(RepositorySigningFailure::Identity)?;
        if self.identity != self.compute_identity()?
            || self.commit_cid.is_empty()
            || self.did != self.did_document_id
            || document_id != self.did_document_id
            || self.did_document_revision != document_cid
            || pds_endpoint != self.pds_endpoint
            || self.authority_kind
                != DidAuthorityKind::for_did(
                    &Did::new(&self.did)
                        .map_err(|_| RepositorySigningFailure::DidDocumentMismatch)?,
                )
                .as_str()
            || self.resolver_source_identity.is_empty()
            || self.resolver_source_version == 0
            || self.observation_source.is_empty()
            || self.authority != format!("{}:{}", self.authority_kind, self.pds_endpoint)
            || self.authority_observation_identity
                != commit_authority_observation_identity(
                    &self.did_document_id,
                    &self.did_document_revision,
                    &self.pds_endpoint,
                    &self.authority_kind,
                    &self.resolver_source_identity,
                    self.resolver_source_version,
                    &self.observation_source,
                )?
            || self.observed_at_unix_millis == 0
            || self.verifier_identity != "neco-atproto.commit-did-authority"
            || self.verifier_version != 1
            || document_cid != self.did_document_bytes_cid
            || observed_key != self.repository_signing_key
            || RepositoryPublicKey::from_did_key_for_state(&self.repository_signing_key)?
                .identity()?
                != self.repository_signing_key_identity
        {
            return Err(RepositorySigningFailure::StaleCapability);
        }
        Ok(())
    }

    pub(crate) fn verify_preserved_commit(
        &self,
        commit_cid: &neco_atproto_core::Cid,
        commit: &CommitData,
        signed_commit_bytes: &[u8],
    ) -> Result<(), RepositorySigningFailure> {
        self.validate_preserved()?;
        if commit
            .signed_bytes()
            .map_err(|_| RepositorySigningFailure::InvalidSignature)?
            != signed_commit_bytes
        {
            return Err(RepositorySigningFailure::InvalidSignature);
        }
        let parsed = neco_atproto_repo::core_cid_to_binary(commit_cid)
            .map_err(|_| RepositorySigningFailure::InvalidSignature)?;
        let signed_bytes_cid = cid_multibase(neco_cid::Codec::Raw, signed_commit_bytes)
            .map_err(RepositorySigningFailure::Hash)?;
        let signature_target_cid = cid_multibase(
            neco_cid::Codec::Raw,
            &commit
                .unsigned_bytes()
                .map_err(|_| RepositorySigningFailure::InvalidSignature)?,
        )
        .map_err(RepositorySigningFailure::Hash)?;
        let computed =
            neco_atproto_repo::cid_bridge::compute_cid(parsed.codec(), signed_commit_bytes)
                .map_err(|cause| RepositorySigningFailure::Hash(ContentHashFailure::Cid(cause)))?;
        if self.commit_cid != commit_cid.as_str()
            || self.did != commit.did().as_str()
            || computed != parsed
            || self.signed_commit_bytes_cid != signed_bytes_cid
            || self.signature_target_bytes_cid != signature_target_cid
        {
            return Err(RepositorySigningFailure::InvalidSignature);
        }
        let key = RepositoryPublicKey::from_did_key_for_state(&self.repository_signing_key)?
            .verification_key()?;
        verify_commit_signature(commit, &key)
            .map_err(|_| RepositorySigningFailure::InvalidSignature)
    }
}

fn commit_authority_observation_identity(
    document_id: &str,
    document_revision: &str,
    pds_endpoint: &str,
    authority_kind: &str,
    resolver_source_identity: &str,
    resolver_source_version: u64,
    observation_source: &str,
) -> Result<String, RepositorySigningFailure> {
    sha256_hex(
        format!(
            "commit-authority-observation-v2\u{1f}{document_id}\u{1f}{document_revision}\u{1f}{pds_endpoint}\u{1f}{authority_kind}\u{1f}{resolver_source_identity}\u{1f}{resolver_source_version}\u{1f}{observation_source}"
        )
        .as_bytes(),
    )
    .map_err(RepositorySigningFailure::Hash)
}

impl RepositoryAuthorityReceipt {
    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn key_identity(&self) -> &str {
        &self.key_identity
    }

    pub fn did_document_revision(&self) -> &str {
        &self.did_document_revision
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, RepositorySigningFailure> {
        serde_json::to_vec(&serde_json::json!({
            "did": self.did.as_str(),
            "keyIdentity": self.key_identity,
            "didKey": self.did_key,
            "documentRevision": self.did_document_revision,
            "documentCid": self.did_document_cid,
            "accountObservationRevision": self.account_observation_revision,
            "lifecycleRevision": self.lifecycle_revision,
        }))
        .map_err(|error| RepositorySigningFailure::ExternalPortFailure(error.to_string()))
    }

    pub fn verification_key(&self) -> Result<SigningKey, RepositorySigningFailure> {
        let public = RepositoryPublicKey::from_did_key_for_state(&self.did_key)?;
        if public.identity()? != self.key_identity {
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        public.verification_key()
    }
}

#[derive(Clone)]
pub struct RepositorySigningService {
    key_port: Arc<dyn RepositoryKeyPort>,
    authority_port: Arc<dyn RepositoryAuthorityPort>,
    capabilities: Arc<Mutex<BTreeMap<String, RepositorySigningCapability>>>,
}

impl RepositorySigningService {
    pub(crate) fn new(
        key_port: Arc<dyn RepositoryKeyPort>,
        authority_port: Arc<dyn RepositoryAuthorityPort>,
    ) -> Self {
        Self {
            key_port,
            authority_port,
            capabilities: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn authorize_public_write(
        &self,
        bearer_did: &Did,
        repository_did: &Did,
        actor_capability_identity: &str,
    ) -> Result<RepositoryAuthorityReceipt, RepositorySigningFailure> {
        if bearer_did != repository_did {
            return Err(RepositorySigningFailure::BearerDidMismatch);
        }
        let (capability, receipt) =
            self.verify_current(repository_did, actor_capability_identity)?;
        self.capabilities
            .lock()
            .map_err(|_| RepositorySigningFailure::ExternalPortFailure("capability mutex".into()))?
            .insert(repository_did.as_str().to_owned(), capability);
        Ok(receipt)
    }

    pub fn signer(&self, did: Did) -> AuthorityBoundRepositorySigner {
        AuthorityBoundRepositorySigner {
            did,
            service: self.clone(),
        }
    }

    pub(crate) fn verify_imported_commit(
        &self,
        commit_cid: &neco_atproto_core::Cid,
        commit: &CommitData,
        signed_commit_bytes: &[u8],
    ) -> Result<CommitDidAuthorityReceipt, RepositorySigningFailure> {
        let authority = self.authority_port.did_authority(commit.did())?;
        let observed_at_unix_millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| RepositorySigningFailure::ExternalPortFailure("system clock".to_owned()))?
            .as_millis()
            .try_into()
            .map_err(|_| {
                RepositorySigningFailure::ExternalPortFailure("system clock".to_owned())
            })?;
        CommitDidAuthorityReceipt::verified(
            commit_cid,
            commit,
            signed_commit_bytes,
            &authority,
            observed_at_unix_millis,
        )
    }

    pub(crate) fn account_signing_key(
        &self,
        did: &Did,
    ) -> Result<String, RepositorySigningFailure> {
        self.key_port.public_key(did).map(|key| key.did_key())
    }

    pub(crate) fn refresh_account_authority(
        &self,
        state: &neco_atproto_identity::plc::VerifiedPlcState,
    ) -> Result<RepositoryAuthorityReceipt, RepositorySigningFailure> {
        let did = state.did();
        let account = self.authority_port.account_authority(did)?;
        let document = state
            .document()
            .map_err(RepositorySigningFailure::Identity)?;
        if account.did != *did || !account.hosted || document.id() != did {
            return Err(RepositorySigningFailure::AccountNotHosted);
        }
        let did_key =
            document_signing_key(document.raw()).map_err(RepositorySigningFailure::Identity)?;
        let public = self.key_port.public_key(did)?;
        if public.did_key() != did_key {
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        Ok(RepositoryAuthorityReceipt {
            did: did.clone(),
            key_identity: public.identity()?,
            did_key,
            did_document_cid: identity_document_revision(document.raw())
                .map_err(RepositorySigningFailure::Hash)?,
            did_document_revision: identity_document_revision(document.raw())
                .map_err(RepositorySigningFailure::Hash)?,
            account_observation_revision: account.availability.receipt().observation_revision(),
            lifecycle_revision: account.lifecycle_revision,
        })
    }

    pub(crate) fn prepare_account_key(
        &self,
    ) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
        self.key_port.prepare_key()
    }

    pub(crate) fn discard_account_key(
        &self,
        prepared: &PreparedRepositoryKey,
    ) -> Result<(), RepositorySigningFailure> {
        self.key_port.discard_prepared_key(prepared)
    }

    pub(crate) fn validate_prepared_account_key(
        &self,
        prepared: &PreparedRepositoryKey,
    ) -> Result<(), RepositorySigningFailure> {
        self.key_port.validate_prepared_key(prepared)
    }

    pub(crate) fn validate_bound_account_key(
        &self,
        did: &Did,
        key_identity: &str,
    ) -> Result<(), RepositorySigningFailure> {
        let public = self.key_port.public_key(did)?;
        if public.identity()? != key_identity {
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        Ok(())
    }

    pub(crate) fn bind_created_account_key(
        &self,
        prepared: &PreparedRepositoryKey,
        did: &Did,
        document_raw: &IdentityJsonValue,
        account_observation_revision: u64,
        lifecycle_revision: u64,
    ) -> Result<RepositoryAuthorityReceipt, RepositorySigningFailure> {
        let bound = self.key_port.bind_prepared_key(prepared, did)?;
        let raw = document_raw.clone();
        let did_key = document_signing_key(&raw).map_err(RepositorySigningFailure::Identity)?;
        if bound.did != *did || bound.public_key.did_key() != did_key {
            let _ = self.key_port.unbind_key(did, &bound.key_identity);
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        let document_cid =
            identity_document_revision(document_raw).map_err(RepositorySigningFailure::Hash)?;
        Ok(RepositoryAuthorityReceipt {
            did: did.clone(),
            key_identity: bound.key_identity,
            did_key,
            did_document_revision: document_cid.clone(),
            did_document_cid: document_cid,
            account_observation_revision,
            lifecycle_revision,
        })
    }

    pub(crate) fn creation_signer(
        &self,
        receipt: RepositoryAuthorityReceipt,
    ) -> impl CommitSigner + Send + Sync {
        CreatedRepositorySigner {
            service: self.clone(),
            receipt,
        }
    }

    pub(crate) fn verify_startup(
        &self,
        did: &Did,
        saved_key_identity: Option<&str>,
        saved_receipt: Option<&[u8]>,
    ) -> Result<(), RepositorySigningFailure> {
        let saved_key_identity =
            saved_key_identity.ok_or(RepositorySigningFailure::KeyUnavailable)?;
        let saved_receipt = saved_receipt.ok_or(RepositorySigningFailure::DidDocumentMismatch)?;
        let account = self.authority_port.account_authority(did)?;
        if account.did != *did || !account.hosted {
            return Err(RepositorySigningFailure::AccountNotHosted);
        }
        if account.availability.is_available()
            && account.lifecycle != RepositoryLifecycleState::EmbeddedPdsActive
        {
            return Err(RepositorySigningFailure::LifecycleInactive);
        }
        let document = self.authority_port.did_authority(did)?;
        if document.did != *did {
            return Err(RepositorySigningFailure::DidDocumentMismatch);
        }
        let did_key = document_signing_key(&document.document_raw)
            .map_err(RepositorySigningFailure::Identity)?;
        let public_key = self.key_port.public_key(did)?;
        if public_key.did_key() != did_key {
            return Err(RepositorySigningFailure::DidDocumentMismatch);
        }
        let key_identity = public_key.identity()?;
        if saved_key_identity != key_identity {
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        let raw = document.document_raw.clone();
        let document_bytes = encode_identity_json(&raw);
        let document_cid = cid_multibase(neco_cid::Codec::Raw, &document_bytes)
            .map_err(RepositorySigningFailure::Hash)?;
        let receipt: serde_json::Value = serde_json::from_slice(saved_receipt)
            .map_err(|_| RepositorySigningFailure::DidDocumentMismatch)?;
        if receipt.get("did").and_then(serde_json::Value::as_str) != Some(did.as_str())
            || receipt
                .get("keyIdentity")
                .and_then(serde_json::Value::as_str)
                != Some(key_identity.as_str())
            || receipt.get("didKey").and_then(serde_json::Value::as_str) != Some(did_key.as_str())
            || receipt
                .get("documentRevision")
                .and_then(serde_json::Value::as_str)
                != Some(document.document_revision.as_str())
            || receipt
                .get("documentCid")
                .and_then(serde_json::Value::as_str)
                != Some(document_cid.as_str())
            || receipt
                .get("accountObservationRevision")
                .and_then(serde_json::Value::as_u64)
                != Some(account.availability.receipt().observation_revision())
            || receipt
                .get("lifecycleRevision")
                .and_then(serde_json::Value::as_u64)
                != Some(account.lifecycle_revision)
        {
            return Err(RepositorySigningFailure::StaleCapability);
        }
        Ok(())
    }

    fn verify_current(
        &self,
        did: &Did,
        actor_capability_identity: &str,
    ) -> Result<(RepositorySigningCapability, RepositoryAuthorityReceipt), RepositorySigningFailure>
    {
        let account = self.authority_port.account_authority(did)?;
        if account.did != *did {
            return Err(RepositorySigningFailure::RepositoryDidMismatch);
        }
        if !account.hosted {
            return Err(RepositorySigningFailure::AccountNotHosted);
        }
        let grant = crate::account::authorize_repository_write(
            did,
            account.hosted,
            &account.availability,
            account.lifecycle == RepositoryLifecycleState::EmbeddedPdsActive,
            account.lifecycle_revision,
            actor_capability_identity,
        )
        .map_err(|error| match error {
            crate::account::AccountAuthorizationFailure::LifecycleInactive => {
                RepositorySigningFailure::LifecycleInactive
            }
            _ => RepositorySigningFailure::AccountAuthorizationDenied,
        })?;
        crate::account::consume_repository_write_grant(
            did,
            account.hosted,
            &account.availability,
            account.lifecycle == RepositoryLifecycleState::EmbeddedPdsActive,
            account.lifecycle_revision,
            actor_capability_identity,
            &grant,
        )
        .map_err(|_| RepositorySigningFailure::AccountAuthorizationDenied)?;
        let document = self.authority_port.did_authority(did)?;
        if !self
            .authority_port
            .session_capability_active(did, actor_capability_identity)?
        {
            return Err(RepositorySigningFailure::StaleCapability);
        }
        if document.did != *did {
            return Err(RepositorySigningFailure::DidDocumentMismatch);
        }
        let raw = document.document_raw.clone();
        let did_key = document_signing_key(&raw).map_err(RepositorySigningFailure::Identity)?;
        parse_did_key(&did_key).map_err(RepositorySigningFailure::Identity)?;
        let public_key = self.key_port.public_key(did)?;
        if public_key.did_key() != did_key {
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        let key_identity = public_key.identity()?;
        let document_bytes = encode_identity_json(&raw);
        let did_document_cid = cid_multibase(neco_cid::Codec::Raw, &document_bytes)
            .map_err(RepositorySigningFailure::Hash)?;
        let capability = RepositorySigningCapability {
            did: did.clone(),
            key_identity: key_identity.clone(),
            did_document_revision: document.document_revision.clone(),
            grant,
        };
        let receipt = RepositoryAuthorityReceipt {
            did: did.clone(),
            key_identity,
            did_key,
            did_document_revision: document.document_revision,
            did_document_cid,
            account_observation_revision: account.availability.receipt().observation_revision(),
            lifecycle_revision: account.lifecycle_revision,
        };
        Ok((capability, receipt))
    }

    fn sign(
        &self,
        did: &Did,
        unsigned_commit: &VerifiedUnsignedCommit,
    ) -> Result<[u8; 64], RepositorySigningFailure> {
        if unsigned_commit.did() != did {
            return Err(RepositorySigningFailure::RepositoryDidMismatch);
        }
        let authorized = self
            .capabilities
            .lock()
            .map_err(|_| RepositorySigningFailure::ExternalPortFailure("capability mutex".into()))?
            .get(did.as_str())
            .cloned()
            .ok_or(RepositorySigningFailure::StaleCapability)?;
        let (current, _) = self
            .verify_current(did, authorized.grant.actor_capability_identity())
            .map_err(|_| RepositorySigningFailure::StaleCapability)?;
        if current != authorized {
            return Err(RepositorySigningFailure::StaleCapability);
        }
        let signature = self.key_port.sign(did, unsigned_commit)?;
        let public = self.key_port.public_key(did)?;
        let commit = neco_atproto_repo::CommitData::new(
            unsigned_commit.did().as_str().to_owned(),
            unsigned_commit.rev().as_str().to_owned(),
            unsigned_commit.data().clone(),
            unsigned_commit.prev().cloned(),
        )
        .map_err(|_| RepositorySigningFailure::InvalidSignature)?
        .with_sig(signature.to_vec());
        verify_commit_signature(&commit, &public.verification_key()?)
            .map_err(|_| RepositorySigningFailure::InvalidSignature)?;
        Ok(signature)
    }

    fn sign_prehash(
        &self,
        did: &Did,
        prehash: [u8; 32],
    ) -> Result<[u8; 64], RepositorySigningFailure> {
        let authorized = self
            .capabilities
            .lock()
            .map_err(|_| RepositorySigningFailure::ExternalPortFailure("capability mutex".into()))?
            .get(did.as_str())
            .cloned()
            .ok_or(RepositorySigningFailure::StaleCapability)?;
        let (current, _) = self
            .verify_current(did, authorized.grant.actor_capability_identity())
            .map_err(|_| RepositorySigningFailure::StaleCapability)?;
        if current != authorized {
            return Err(RepositorySigningFailure::StaleCapability);
        }
        self.key_port
            .sign_prehash(did, prehash)
            .map_err(|_| RepositorySigningFailure::InvalidSignature)
    }
}

pub struct AuthorityBoundRepositorySigner {
    did: Did,
    service: RepositorySigningService,
}

struct CreatedRepositorySigner {
    service: RepositorySigningService,
    receipt: RepositoryAuthorityReceipt,
}

impl CommitSigner for CreatedRepositorySigner {
    fn sign(&self, unsigned: &VerifiedUnsignedCommit) -> Result<[u8; 64], CommitSignError> {
        if unsigned.did() != &self.receipt.did || unsigned.prev().is_some() {
            return Err(CommitSignError::SignFailed);
        }
        self.service
            .validate_bound_account_key(&self.receipt.did, &self.receipt.key_identity)
            .map_err(|_| CommitSignError::SignFailed)?;
        let signature = self
            .service
            .key_port
            .sign(&self.receipt.did, unsigned)
            .map_err(|_| CommitSignError::SignFailed)?;
        let public = self
            .service
            .key_port
            .public_key(&self.receipt.did)
            .map_err(|_| CommitSignError::SignFailed)?;
        let commit = CommitData::new(
            unsigned.did().as_str().to_owned(),
            unsigned.rev().as_str().to_owned(),
            unsigned.data().clone(),
            None,
        )
        .map_err(|_| CommitSignError::SignFailed)?
        .with_sig(signature.to_vec());
        verify_commit_signature(
            &commit,
            &public
                .verification_key()
                .map_err(|_| CommitSignError::SignFailed)?,
        )
        .map_err(|_| CommitSignError::SignFailed)?;
        Ok(signature)
    }

    fn sign_prehash(&self, _prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        Err(CommitSignError::SignFailed)
    }
}

impl CommitSigner for AuthorityBoundRepositorySigner {
    fn sign(&self, unsigned_commit: &VerifiedUnsignedCommit) -> Result<[u8; 64], CommitSignError> {
        self.service
            .sign(&self.did, unsigned_commit)
            .map_err(|_| CommitSignError::SignFailed)
    }

    fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        self.service
            .sign_prehash(&self.did, prehash)
            .map_err(|_| CommitSignError::SignFailed)
    }
}

fn encode_identity_json(value: &IdentityJsonValue) -> Vec<u8> {
    value.to_string().into_bytes()
}

pub(crate) fn document_signing_key(
    raw: &IdentityJsonValue,
) -> Result<String, neco_atproto_identity::failure::IdentityFailure> {
    use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
    let did = raw
        .get("id")
        .and_then(IdentityJsonValue::as_str)
        .and_then(|value| Did::new(value).ok())
        .ok_or_else(|| {
            IdentityFailure::new(
                IdentityFailureKind::MalformedResponse,
                "pds_document_key",
                "pds-document",
                "id",
                "DID is missing or invalid",
            )
        })?;
    let document = decode_did_document(
        &did,
        &encode_identity_json(raw),
        "pds-document",
        SourceKind::Plc,
    )?;
    let key = document.signing_key().ok_or_else(|| {
        IdentityFailure::new(
            IdentityFailureKind::Projection,
            "pds_document_key",
            document.origin(),
            "verificationMethod",
            "atproto signing key is missing",
        )
    })?;
    Ok(encode_did_key(key))
}

pub(crate) fn normalized_pds_endpoint(
    did: &Did,
    endpoint: &str,
) -> Result<String, neco_atproto_identity::failure::IdentityFailure> {
    use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
    let raw = serde_json::json!({"id": did.as_str(), "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": endpoint}]});
    let document = decode_did_document(
        did,
        &encode_identity_json(&raw),
        "pds-endpoint",
        SourceKind::Plc,
    )?;
    document
        .pds_endpoint()
        .map_err(Clone::clone)?
        .map(str::to_owned)
        .ok_or_else(|| {
            IdentityFailure::new(
                IdentityFailureKind::Projection,
                "pds_endpoint",
                "pds-endpoint",
                "service",
                "PDS endpoint is missing",
            )
        })
}

pub(crate) fn identity_document_revision(
    raw: &IdentityJsonValue,
) -> Result<String, ContentHashFailure> {
    let bytes = encode_identity_json(raw);
    cid_multibase(neco_cid::Codec::Raw, &bytes)
}

fn sync_file(path: &Path) -> Result<(), RepositorySigningFailure> {
    OpenOptions::new()
        .read(true)
        .open(path)
        .and_then(|file| file.sync_all())
        .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))
}

fn sync_directory(path: &Path) -> Result<(), RepositorySigningFailure> {
    OpenOptions::new()
        .read(true)
        .open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))
}

fn json_required_string(
    value: &serde_json::Value,
    name: &str,
) -> Result<String, RepositorySigningFailure> {
    value
        .get(name)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| RepositorySigningFailure::ExternalPortFailure(format!("{name} is absent")))
}

fn json_required_bool(
    value: &serde_json::Value,
    name: &str,
) -> Result<bool, RepositorySigningFailure> {
    value
        .get(name)
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| RepositorySigningFailure::ExternalPortFailure(format!("{name} is absent")))
}

fn json_required_u64(
    value: &serde_json::Value,
    name: &str,
) -> Result<u64, RepositorySigningFailure> {
    value
        .get(name)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| RepositorySigningFailure::ExternalPortFailure(format!("{name} is absent")))
}

#[cfg(unix)]
pub(crate) fn ensure_directory_owner_only(path: &Path) -> Result<(), RepositorySigningFailure> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(RepositorySigningFailure::FileSecurity(
            "repository key directory must be a directory".to_owned(),
        ));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| RepositorySigningFailure::FileSecurity(error.to_string()))
}

#[cfg(not(unix))]
pub(crate) fn ensure_directory_owner_only(_path: &Path) -> Result<(), RepositorySigningFailure> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn ensure_file_owner_only(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), RepositorySigningFailure> {
    use std::os::unix::fs::PermissionsExt;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(RepositorySigningFailure::FileSecurity(format!(
            "repository key has non-owner permissions: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn ensure_file_owner_only(
    _path: &Path,
    _metadata: &fs::Metadata,
) -> Result<(), RepositorySigningFailure> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_core::Cid;
    use neco_atproto_repo::commit_sign::VerifiedUnsignedCommit;
    use neco_cid::{Base, Codec};

    #[derive(Clone)]
    struct MutableKeyPort {
        secret: Arc<Mutex<neco_secp::SecretKey>>,
        fail: Arc<Mutex<bool>>,
    }

    impl MutableKeyPort {
        fn new(seed: u8) -> Self {
            Self {
                secret: Arc::new(Mutex::new(
                    neco_secp::SecretKey::from_bytes([seed; 32]).expect("key"),
                )),
                fail: Arc::new(Mutex::new(false)),
            }
        }

        fn rotate(&self, seed: u8) {
            *self.secret.lock().expect("key mutex") =
                neco_secp::SecretKey::from_bytes([seed; 32]).expect("key");
        }
    }

    impl RepositoryKeyPort for MutableKeyPort {
        fn prepare_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
            PreparedRepositoryKey::from_port("mutable-prepared", self.public_key(&did())?)
        }

        fn bind_prepared_key(
            &self,
            prepared: &PreparedRepositoryKey,
            did: &Did,
        ) -> Result<BoundRepositoryKey, RepositorySigningFailure> {
            Ok(BoundRepositoryKey {
                did: did.clone(),
                key_identity: prepared.public_key().identity()?,
                public_key: prepared.public_key().clone(),
            })
        }

        fn discard_prepared_key(
            &self,
            _prepared: &PreparedRepositoryKey,
        ) -> Result<(), RepositorySigningFailure> {
            Ok(())
        }

        fn unbind_key(
            &self,
            _did: &Did,
            _key_identity: &str,
        ) -> Result<(), RepositorySigningFailure> {
            Ok(())
        }

        fn public_key(&self, _did: &Did) -> Result<RepositoryPublicKey, RepositorySigningFailure> {
            if *self.fail.lock().expect("failure mutex") {
                return Err(RepositorySigningFailure::ExternalPortFailure(
                    "injected".to_owned(),
                ));
            }
            let public = self
                .secret
                .lock()
                .expect("key mutex")
                .public_key()
                .map_err(|_| RepositorySigningFailure::InvalidKey)?;
            Ok(RepositoryPublicKey::new(
                neco_atproto_identity::did_key::KeyAlgorithm::Secp256k1,
                &(public.to_sec1_bytes()),
            )
            .expect("validated repository public key"))
        }

        fn sign(
            &self,
            did: &Did,
            unsigned_commit: &VerifiedUnsignedCommit,
        ) -> Result<[u8; 64], RepositorySigningFailure> {
            if unsigned_commit.did() != did {
                return Err(RepositorySigningFailure::RepositoryDidMismatch);
            }
            if *self.fail.lock().expect("failure mutex") {
                return Err(RepositorySigningFailure::ExternalPortFailure(
                    "injected".to_owned(),
                ));
            }
            self.secret
                .lock()
                .expect("key mutex")
                .sign_ecdsa_prehash(unsigned_commit.prehash().expect("prehash"))
                .map(|signature| signature.to_bytes())
                .map_err(|_| RepositorySigningFailure::InvalidSignature)
        }

        fn sign_prehash(
            &self,
            did: &Did,
            prehash: [u8; 32],
        ) -> Result<[u8; 64], RepositorySigningFailure> {
            if *self.fail.lock().expect("failure mutex") {
                return Err(RepositorySigningFailure::ExternalPortFailure(
                    "injected".to_owned(),
                ));
            }
            let _ = did;
            self.secret
                .lock()
                .expect("key mutex")
                .sign_ecdsa_prehash(prehash)
                .map(|signature| signature.to_bytes())
                .map_err(|_| RepositorySigningFailure::InvalidSignature)
        }
    }

    #[derive(Clone)]
    struct MutableAuthority {
        account: Arc<Mutex<AccountAuthorityInput>>,
        document: Arc<Mutex<DidAuthorityInput>>,
        session_active: Arc<Mutex<bool>>,
    }

    impl RepositoryAuthorityPort for MutableAuthority {
        fn account_authority(
            &self,
            _did: &Did,
        ) -> Result<AccountAuthorityInput, RepositorySigningFailure> {
            Ok(self.account.lock().expect("account mutex").clone())
        }

        fn did_authority(&self, _did: &Did) -> Result<DidAuthorityInput, RepositorySigningFailure> {
            Ok(self.document.lock().expect("document mutex").clone())
        }

        fn session_capability_active(
            &self,
            _did: &Did,
            capability_identity: &str,
        ) -> Result<bool, RepositorySigningFailure> {
            Ok(!capability_identity.is_empty()
                && *self.session_active.lock().expect("session mutex"))
        }
    }

    fn did() -> Did {
        Did::new("did:plc:alice123").expect("did")
    }

    fn document(did: &Did, did_key: &str, _revision: &str) -> DidAuthorityInput {
        let document_raw = serde_json::json!({
            "id": did.as_str(),
            "verificationMethod": [{"id": format!("{}#atproto", did.as_str()), "type": "Multikey", "controller": did.as_str(), "publicKeyMultibase": did_key.strip_prefix("did:key:").expect("did:key")}],
            "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://pds.example"}],
        });
        DidAuthorityInput {
            did: did.clone(),
            pds_endpoint: "https://pds.example".to_owned(),
            document_revision: identity_document_revision(&document_raw).expect("revision"),
            document_raw,
            resolver_source_identity: "fixture.identity-resolver".to_owned(),
            resolver_source_version: 1,
            authority_kind: DidAuthorityKind::for_did(did),
            observation_source: format!("fixture-resolver:{}", did.as_str()),
        }
    }

    fn setup() -> (
        RepositorySigningService,
        MutableKeyPort,
        MutableAuthority,
        VerifiedUnsignedCommit,
    ) {
        let did = did();
        let key = MutableKeyPort::new(7);
        let did_key = key.public_key(&did).expect("public").did_key();
        let authority = MutableAuthority {
            account: Arc::new(Mutex::new(AccountAuthorityInput {
                did: did.clone(),
                hosted: true,
                availability: crate::account::AccountAvailability::from_wire(
                    &did,
                    "https://pds.example",
                    true,
                    None,
                    4,
                )
                .expect("availability"),
                lifecycle: RepositoryLifecycleState::EmbeddedPdsActive,
                lifecycle_revision: 9,
            })),
            document: Arc::new(Mutex::new(document(&did, &did_key, "doc-3"))),
            session_active: Arc::new(Mutex::new(true)),
        };
        let service =
            RepositorySigningService::new(Arc::new(key.clone()), Arc::new(authority.clone()));
        let data = Cid::new(
            neco_cid::Cid::compute(Codec::DagCbor, b"mst")
                .expect("CID")
                .to_multibase(Base::Base32Lower),
        )
        .expect("cid");
        let commit = neco_atproto_repo::CommitData::new(
            did.as_str().to_owned(),
            "3k7c4o5j7z2ab".to_owned(),
            data,
            None,
        )
        .expect("commit");
        (
            service,
            key,
            authority,
            VerifiedUnsignedCommit::new(&commit).expect("unsigned"),
        )
    }

    #[test]
    fn authorized_k256_commit_is_signed_and_reverified() {
        let (service, _, _, unsigned) = setup();
        let did = did();
        service
            .authorize_public_write(&did, &did, "session-capability")
            .expect("authority");
        let signature = service.sign(&did, &unsigned).expect("signature");
        assert_ne!(signature, [0; 64]);
    }

    #[test]
    fn bearer_repository_and_unsigned_did_mismatches_are_distinct() {
        let (service, _, _, unsigned) = setup();
        let did = did();
        let other = Did::new("did:plc:bob123").expect("did");
        assert_eq!(
            service.authorize_public_write(&other, &did, "session-capability"),
            Err(RepositorySigningFailure::BearerDidMismatch)
        );
        service
            .authorize_public_write(&did, &did, "session-capability")
            .expect("authority");
        assert_eq!(
            service.sign(&other, &unsigned),
            Err(RepositorySigningFailure::RepositoryDidMismatch)
        );
    }

    #[test]
    fn inactive_status_and_unhosted_accounts_are_denied() {
        let (service, _, authority, _) = setup();
        let did = did();
        authority.account.lock().expect("account").availability =
            crate::account::AccountAvailability::from_wire(
                &did,
                "https://pds.example",
                false,
                None,
                5,
            )
            .expect("availability");
        assert_eq!(
            service.authorize_public_write(&did, &did, "session-capability"),
            Err(RepositorySigningFailure::AccountAuthorizationDenied)
        );
        let mut account = authority.account.lock().expect("account");
        account.availability = crate::account::AccountAvailability::from_wire(
            &did,
            "https://pds.example",
            true,
            Some("suspended"),
            6,
        )
        .expect("availability");
        drop(account);
        assert_eq!(
            service.authorize_public_write(&did, &did, "session-capability"),
            Err(RepositorySigningFailure::AccountAuthorizationDenied)
        );
        let mut account = authority.account.lock().expect("account");
        account.hosted = false;
        drop(account);
        assert_eq!(
            service.authorize_public_write(&did, &did, "session-capability"),
            Err(RepositorySigningFailure::AccountNotHosted)
        );
    }

    #[test]
    fn inactive_lifecycle_is_denied() {
        let (service, _, authority, _) = setup();
        let did = did();
        authority.account.lock().expect("account").lifecycle =
            RepositoryLifecycleState::EmbeddedPdsInactive;
        assert_eq!(
            service.authorize_public_write(&did, &did, "session-capability"),
            Err(RepositorySigningFailure::LifecycleInactive)
        );
    }

    #[test]
    fn key_rotation_and_observation_revision_make_capability_stale() {
        let (service, _key, authority, unsigned) = setup();
        let did = did();
        service
            .authorize_public_write(&did, &did, "session-capability")
            .expect("authority");
        authority.account.lock().expect("account").availability =
            crate::account::AccountAvailability::from_wire(
                &did,
                "https://pds.example",
                true,
                None,
                5,
            )
            .expect("availability");
        assert_eq!(
            service.sign(&did, &unsigned),
            Err(RepositorySigningFailure::StaleCapability)
        );

        let (service, key, authority, unsigned) = setup();
        service
            .authorize_public_write(&did, &did, "session-capability")
            .expect("authority");
        key.rotate(8);
        assert_eq!(
            service.sign(&did, &unsigned),
            Err(RepositorySigningFailure::StaleCapability)
        );
        let new_did_key = key.public_key(&did).expect("public").did_key();
        *authority.document.lock().expect("document") = document(&did, &new_did_key, "doc-4");
        service
            .authorize_public_write(&did, &did, "session-capability")
            .expect("rotated authority");
        service.sign(&did, &unsigned).expect("rotated signature");
    }

    #[test]
    fn revoked_actor_capability_is_stale_at_signing_time() {
        let (service, _, authority, unsigned) = setup();
        let did = did();
        service
            .authorize_public_write(&did, &did, "session-capability")
            .expect("authority");
        *authority
            .session_active
            .lock()
            .expect("actor capability mutex") = false;
        assert_eq!(
            service.sign(&did, &unsigned),
            Err(RepositorySigningFailure::StaleCapability)
        );
    }

    #[test]
    fn external_port_failure_is_reported() {
        let (service, key, _, _) = setup();
        *key.fail.lock().expect("failure mutex") = true;
        assert!(matches!(
            service.authorize_public_write(&did(), &did(), "session-capability"),
            Err(RepositorySigningFailure::ExternalPortFailure(_))
        ));
    }

    #[test]
    fn p256_public_keys_are_accepted_for_verification() {
        let secret = neco_p256::SecretKey::generate().expect("p256");
        let public = secret.public_key().expect("public");
        let bytes = public.to_sec1_bytes();
        let key =
            RepositoryPublicKey::new(neco_atproto_identity::did_key::KeyAlgorithm::P256, &(bytes))
                .expect("validated repository public key");
        assert!(matches!(key.verification_key(), Ok(SigningKey::P256(_))));
        assert_eq!(
            parse_did_key(&key.did_key()).expect("did:key").algorithm(),
            KeyAlgorithm::P256
        );
    }

    #[test]
    fn external_p256_port_signs_and_reverifies_commit() {
        #[derive(Clone)]
        struct P256Port(Arc<neco_p256::SecretKey>);
        impl RepositoryKeyPort for P256Port {
            fn prepare_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
                PreparedRepositoryKey::from_port("p256-prepared", self.public_key(&did())?)
            }

            fn bind_prepared_key(
                &self,
                prepared: &PreparedRepositoryKey,
                did: &Did,
            ) -> Result<BoundRepositoryKey, RepositorySigningFailure> {
                Ok(BoundRepositoryKey {
                    did: did.clone(),
                    key_identity: prepared.public_key().identity()?,
                    public_key: prepared.public_key().clone(),
                })
            }

            fn discard_prepared_key(
                &self,
                _prepared: &PreparedRepositoryKey,
            ) -> Result<(), RepositorySigningFailure> {
                Ok(())
            }

            fn unbind_key(
                &self,
                _did: &Did,
                _key_identity: &str,
            ) -> Result<(), RepositorySigningFailure> {
                Ok(())
            }

            fn public_key(
                &self,
                _did: &Did,
            ) -> Result<RepositoryPublicKey, RepositorySigningFailure> {
                let public = self
                    .0
                    .public_key()
                    .map_err(|_| RepositorySigningFailure::InvalidKey)?;
                Ok(RepositoryPublicKey::new(
                    neco_atproto_identity::did_key::KeyAlgorithm::P256,
                    &(public.to_sec1_bytes()),
                )
                .expect("validated repository public key"))
            }

            fn sign(
                &self,
                did: &Did,
                unsigned_commit: &VerifiedUnsignedCommit,
            ) -> Result<[u8; 64], RepositorySigningFailure> {
                if unsigned_commit.did() != did {
                    return Err(RepositorySigningFailure::RepositoryDidMismatch);
                }
                self.0
                    .sign_ecdsa_prehash(unsigned_commit.prehash().expect("prehash"))
                    .map(|signature| signature.to_bytes())
                    .map_err(|_| RepositorySigningFailure::InvalidSignature)
            }
        }

        let (_, _, authority, unsigned) = setup();
        let did = did();
        let port = P256Port(Arc::new(neco_p256::SecretKey::generate().expect("p256")));
        let did_key = port.public_key(&did).expect("public").did_key();
        *authority.document.lock().expect("document") = document(&did, &did_key, "p256-doc");
        let service = RepositorySigningService::new(Arc::new(port), Arc::new(authority));
        service
            .authorize_public_write(&did, &did, "session-capability")
            .expect("authority");
        service.sign(&did, &unsigned).expect("signature");
    }

    #[test]
    fn modified_external_signature_is_rejected_before_publication() {
        #[derive(Clone)]
        struct CorruptingPort(MutableKeyPort);
        impl RepositoryKeyPort for CorruptingPort {
            fn prepare_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
                self.0.prepare_key()
            }

            fn bind_prepared_key(
                &self,
                prepared: &PreparedRepositoryKey,
                did: &Did,
            ) -> Result<BoundRepositoryKey, RepositorySigningFailure> {
                self.0.bind_prepared_key(prepared, did)
            }

            fn discard_prepared_key(
                &self,
                prepared: &PreparedRepositoryKey,
            ) -> Result<(), RepositorySigningFailure> {
                self.0.discard_prepared_key(prepared)
            }

            fn unbind_key(
                &self,
                did: &Did,
                key_identity: &str,
            ) -> Result<(), RepositorySigningFailure> {
                self.0.unbind_key(did, key_identity)
            }

            fn public_key(
                &self,
                did: &Did,
            ) -> Result<RepositoryPublicKey, RepositorySigningFailure> {
                self.0.public_key(did)
            }

            fn sign(
                &self,
                did: &Did,
                unsigned_commit: &VerifiedUnsignedCommit,
            ) -> Result<[u8; 64], RepositorySigningFailure> {
                let mut signature = self.0.sign(did, unsigned_commit)?;
                signature[0] ^= 1;
                Ok(signature)
            }
        }

        let (_, key, authority, unsigned) = setup();
        let service =
            RepositorySigningService::new(Arc::new(CorruptingPort(key)), Arc::new(authority));
        let did = did();
        service
            .authorize_public_write(&did, &did, "session-capability")
            .expect("authority");
        assert_eq!(
            service.sign(&did, &unsigned),
            Err(RepositorySigningFailure::InvalidSignature)
        );
    }

    #[test]
    fn commit_authority_receipt_binds_every_verification_input() {
        let (_, key, authority, _) = setup();
        let did = did();
        let data = Cid::new(
            neco_cid::Cid::compute(Codec::DagCbor, b"mst")
                .expect("CID")
                .to_multibase(Base::Base32Lower),
        )
        .expect("data CID");
        let unsigned = CommitData::new(
            did.as_str().to_owned(),
            "3k7c4o5j7z2ab".to_owned(),
            data,
            None,
        )
        .expect("commit");
        let digest = neco_sha2::Sha256::digest(&unsigned.unsigned_bytes().expect("unsigned bytes"))
            .expect("SHA-256");
        let signature = key
            .secret
            .lock()
            .expect("key")
            .sign_ecdsa_prehash(digest)
            .expect("signature")
            .to_bytes()
            .to_vec();
        let commit = unsigned.with_sig(signature);
        let signed = commit.signed_bytes().expect("signed bytes");
        let root = Cid::new(
            neco_cid::Cid::compute(Codec::DagCbor, &signed)
                .expect("CID")
                .to_multibase(Base::Base32Lower),
        )
        .expect("root CID");
        let observation = authority.document.lock().expect("document").clone();
        let receipt = CommitDidAuthorityReceipt::verified(&root, &commit, &signed, &observation, 1)
            .expect("receipt");
        receipt.validate_preserved().expect("preserved");

        macro_rules! rejects {
            ($field:ident, $value:expr) => {{
                let mut changed = receipt.clone();
                changed.$field = $value;
                assert_eq!(
                    changed.validate_preserved(),
                    Err(RepositorySigningFailure::StaleCapability),
                    "{}",
                    stringify!($field)
                );
            }};
        }
        rejects!(commit_cid, "changed".to_owned());
        let mut changed_did = receipt.clone();
        changed_did.did = "did:plc:changed".to_owned();
        assert!(matches!(
            changed_did.validate_preserved(),
            Err(RepositorySigningFailure::Identity(cause))
                if cause.kind() == neco_atproto_identity::IdentityFailureKind::MalformedResponse
                    && cause.operation() == "decode_did_document"
                    && cause.locator() == "id"
        ));
        rejects!(signed_commit_bytes_cid, "changed".to_owned());
        rejects!(signature_target_bytes_cid, "changed".to_owned());
        rejects!(did_document_bytes_cid, "changed".to_owned());
        let mut changed_document = receipt.clone();
        changed_document.did_document_bytes.push(b' ');
        assert!(changed_document.validate_preserved().is_err());
        rejects!(did_document_id, "did:plc:changed".to_owned());
        rejects!(did_document_revision, "changed".to_owned());
        rejects!(pds_endpoint, "https://changed.example".to_owned());
        rejects!(authority_kind, "changed".to_owned());
        rejects!(resolver_source_identity, "changed".to_owned());
        rejects!(resolver_source_version, 2);
        rejects!(observation_source, "changed".to_owned());
        rejects!(authority_observation_identity, "changed".to_owned());
        rejects!(authority, "changed".to_owned());
        rejects!(observed_at_unix_millis, 2);
        rejects!(verifier_identity, "changed".to_owned());
        rejects!(verifier_version, 2);
        rejects!(repository_signing_key_identity, "changed".to_owned());
        let mut changed_key = receipt.clone();
        changed_key.repository_signing_key = "did:key:invalid".to_owned();
        assert!(changed_key.validate_preserved().is_err());
    }

    #[test]
    fn file_key_is_atomic_owner_only_and_rejects_symlink() {
        let directory = tempfile::tempdir().expect("directory");
        let port = FileRepositoryKeyPort::open(directory.path()).expect("port");
        let did = did();
        let discarded = port.prepare_key().expect("prepare");
        assert_eq!(
            port.public_key(&did),
            Err(RepositorySigningFailure::KeyUnavailable)
        );
        port.discard_prepared_key(&discarded).expect("discard");
        assert!(std::fs::read_dir(directory.path().join("prepared"))
            .expect("prepared directory")
            .next()
            .is_none());
        let first = port.provision_k256(&did).expect("provision");
        assert_eq!(port.provision_k256(&did).expect("reopen"), first);
        let path = port.key_path(&did).expect("key path");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            assert_eq!(
                fs::metadata(&path).expect("metadata").permissions().mode() & 0o777,
                0o600
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("permissions");
            assert!(matches!(
                port.public_key(&did),
                Err(RepositorySigningFailure::FileSecurity(_))
            ));
            fs::remove_file(&path).expect("remove");
            symlink("/dev/null", &path).expect("symlink");
            assert!(matches!(
                port.public_key(&did),
                Err(RepositorySigningFailure::FileSecurity(_))
            ));
        }
    }
}
