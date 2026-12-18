//! PDS core types: error enum, domain structs (Account, Session, RepoEntry, PdsCore),
//! utility functions (blob CID, auth store key), PdsCore basic impl block,
//! and the full `PdsContext` trait implementation for `PdsCore`.

use neco_atproto_repo::commit_manager::{RecordSchemaValidator, ValidateMode};
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::json::JsonValueExt;
use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::api::PdsTokenIssuer;
use crate::content_hash::ContentHashFailure;
use crate::contracts::encode_exact_json_bytes as json_encode;
use crate::store_adapter::PdsStoreAdapter;
use neco_atproto_core::{Cid, Did, Handle};
use neco_atproto_identity::plc::{PlcOperationBuilder, PlcSigner, VerifiedPlcState};
use neco_atproto_identity::resolver::IdentityResolver;
use neco_atproto_identity::types::DidDocument;
use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError};
use neco_atproto_repo::commit_manager::CommitManager;
use neco_atproto_repo::CommitData;
use neco_atproto_server_core::context::{
    ApplyWritesInput, ApplyWritesOutput, CreateRecordOutput, PdsContext, PdsContextError,
    RecordProofOutcome, RepositoryOperationFailure, SyncGetRecordInput, UploadBlobOutput,
};
use neco_atproto_server_core::PdsState;
use neco_atproto_sync::{EventBus, SubscribeReposFrame, UnboundedEventChannel};
use neco_atproto_xrpc::server::AuthScope;
use neco_cid::Codec;
use necoherence::exact_json::JsonValue;

#[cfg(feature = "test-fixtures")]
pub(crate) fn crash_account_creation_at(point: &str) {
    if std::env::var("PDS_ACCOUNT_CRASH_POINT").as_deref() == Ok(point) {
        std::process::abort();
    }
}

#[cfg(not(feature = "test-fixtures"))]
pub(crate) fn crash_account_creation_at(_point: &str) {}

#[cfg(feature = "test-fixtures")]
type FailureHookFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

#[cfg(feature = "test-fixtures")]
fn failure_hook_slot() -> &'static std::sync::Mutex<Option<FailureHookFn>> {
    static FAILURE_HOOK: std::sync::OnceLock<std::sync::Mutex<Option<FailureHookFn>>> =
        std::sync::OnceLock::new();
    FAILURE_HOOK.get_or_init(|| std::sync::Mutex::new(None))
}

#[cfg(feature = "test-fixtures")]
pub struct AccountCreationFailureHookGuard {
    _serial: std::sync::MutexGuard<'static, ()>,
}

#[cfg(feature = "test-fixtures")]
impl Drop for AccountCreationFailureHookGuard {
    fn drop(&mut self) {
        let mut slot = match failure_hook_slot().lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *slot = None;
    }
}

#[cfg(feature = "test-fixtures")]
pub fn install_account_creation_failure_hook(
    hook: impl Fn(&str) -> bool + Send + Sync + 'static,
) -> AccountCreationFailureHookGuard {
    static HOOK_OWNER: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let owner = HOOK_OWNER.get_or_init(|| std::sync::Mutex::new(()));
    let serial = match owner.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut slot = match failure_hook_slot().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *slot = Some(Arc::new(hook));
    AccountCreationFailureHookGuard { _serial: serial }
}

#[cfg(feature = "test-fixtures")]
pub(crate) fn fail_account_creation_at(point: &str) -> bool {
    if std::env::var("PDS_ACCOUNT_FAIL_POINT").as_deref() == Ok(point) {
        return true;
    }
    let hook = match failure_hook_slot().lock() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    hook.is_some_and(|f| f(point))
}

#[cfg(not(feature = "test-fixtures"))]
pub(crate) fn fail_account_creation_at(_point: &str) -> bool {
    false
}

#[cfg(feature = "test-fixtures")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PausePoint {
    AccountAdmitted,
    ConfirmationDecided,
    ConfirmationSequenced,
    InviteDecided,
    InviteRead,
    PlcSubmitting,
    SingleUseAdmitted,
}

#[cfg(not(feature = "test-fixtures"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PausePoint {
    AccountAdmitted,
    ConfirmationDecided,
    ConfirmationSequenced,
    InviteDecided,
    InviteRead,
    PlcSubmitting,
    SingleUseAdmitted,
}

#[cfg(feature = "test-fixtures")]
type PauseHookFn = Arc<dyn Fn(PausePoint) + Send + Sync>;

#[cfg(feature = "test-fixtures")]
fn pause_hook_slot() -> &'static std::sync::Mutex<Option<PauseHookFn>> {
    static PAUSE_HOOK: std::sync::OnceLock<std::sync::Mutex<Option<PauseHookFn>>> =
        std::sync::OnceLock::new();
    PAUSE_HOOK.get_or_init(|| std::sync::Mutex::new(None))
}

#[cfg(feature = "test-fixtures")]
pub struct PauseHookGuard {
    _serial: std::sync::MutexGuard<'static, ()>,
}

#[cfg(feature = "test-fixtures")]
impl Drop for PauseHookGuard {
    fn drop(&mut self) {
        let mut slot = match pause_hook_slot().lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *slot = None;
    }
}

#[cfg(feature = "test-fixtures")]
pub fn install_pause_hook(hook: impl Fn(PausePoint) + Send + Sync + 'static) -> PauseHookGuard {
    static HOOK_OWNER: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let owner = HOOK_OWNER.get_or_init(|| std::sync::Mutex::new(()));
    let serial = match owner.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut slot = match pause_hook_slot().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *slot = Some(Arc::new(hook));
    PauseHookGuard { _serial: serial }
}

#[cfg(feature = "test-fixtures")]
pub(crate) fn pause_at(point: PausePoint) {
    let hook = match pause_hook_slot().lock() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    if let Some(hook) = hook {
        hook(point);
    }
}

#[cfg(not(feature = "test-fixtures"))]
pub(crate) fn pause_at(_point: PausePoint) {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenPart {
    Structure,
    Signature,
    Payload,
    Scope,
    Claim(&'static str),
}

/// PDS operation errors.
#[derive(Debug)]
pub enum PdsError {
    AccountExists,
    HandleTaken,
    AccountNotFound,
    InvalidCredentials {
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    SessionNotFound,
    TokenExpired,
    TokenInvalid {
        part: TokenPart,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    TokenIssue {
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    BlobNotFound,
    Internal(ServerFailure),
    Identity(neco_atproto_identity::failure::IdentityFailure),
    Contracts(crate::contracts::PdsContractFailure),
}

impl std::fmt::Display for PdsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccountExists => write!(f, "account already exists"),
            Self::HandleTaken => write!(f, "handle already taken"),
            Self::AccountNotFound => write!(f, "account not found"),
            Self::InvalidCredentials { .. } => write!(f, "invalid credentials"),
            Self::SessionNotFound => write!(f, "session not found"),
            Self::TokenExpired => write!(f, "token expired"),
            Self::TokenInvalid { .. } => write!(f, "token invalid"),
            Self::TokenIssue { source } => write!(f, "token issue failed: {source}"),
            Self::BlobNotFound => write!(f, "blob not found"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
            Self::Identity(cause) => write!(f, "identity failure: {cause}"),
            Self::Contracts(cause) => write!(f, "contract initialization failure: {cause}"),
        }
    }
}

impl std::error::Error for PdsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidCredentials { source } => source
                .as_deref()
                .map(|err| err as &(dyn std::error::Error + 'static)),
            Self::TokenInvalid { source, .. } => source
                .as_deref()
                .map(|err| err as &(dyn std::error::Error + 'static)),
            Self::TokenIssue { source } => Some(&**source),
            Self::Internal(failure) => Some(failure),
            Self::Identity(failure) => Some(failure),
            Self::Contracts(failure) => Some(failure),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct PlcPublicationFailure {
    pub submission: Option<neco_atproto_identity::failure::IdentityFailure>,
    pub observation: neco_atproto_identity::failure::IdentityFailure,
}

impl std::fmt::Display for PlcPublicationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.submission {
            Some(failure) => write!(f, "submission failed: {failure}; ")?,
            None => f.write_str("submission accepted; ")?,
        }
        write!(f, "observation failed: {}", self.observation)
    }
}

impl std::error::Error for PlcPublicationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.observation)
    }
}

#[derive(Clone)]
pub(crate) struct Account {
    pub(crate) did: Did,
    pub(crate) handle: Handle,
    pub(crate) email: Option<String>,
    #[allow(dead_code)]
    pub(crate) indexed_at: String,
    pub(crate) password_hash: String,
    pub(crate) declaration: crate::account_lifecycle::AccountDeclaration,
    pub(crate) credentials_revoked: bool,
    pub(crate) availability: crate::account::AccountAvailability,
}

impl Account {
    pub(crate) fn permits_bearer_session(&self) -> bool {
        if self.credentials_revoked {
            return false;
        }
        let policy = self.availability.policy();
        if !matches!(
            policy,
            crate::account::AccountStatusPolicy::Normal
                | crate::account::AccountStatusPolicy::RepositoryRepair
        ) {
            return false;
        }
        self.availability.is_available()
            || policy == crate::account::AccountStatusPolicy::RepositoryRepair
    }
}

pub(crate) struct PendingAccountRepositoryKey {
    pub(crate) prepared: crate::signing::PreparedRepositoryKey,
    pub(crate) document: DidDocument,
    pub(crate) durable_genesis: bool,
    pub(crate) intent: Option<crate::persistent_state::PendingPlcGenesis>,
}

fn prepared_key_from_intent(
    intent: &crate::persistent_state::PendingPlcGenesis,
) -> Result<crate::signing::PreparedRepositoryKey, PdsContextError> {
    let public =
        crate::signing::RepositoryPublicKey::from_did_key_for_state(&intent.repository_did_key)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "prepared_key_from_intent",
                        "pending repository key decoding failed",
                    )
                    .with_source(error),
                )
            })?;
    crate::signing::PreparedRepositoryKey::from_port(intent.preparation_identity.clone(), public)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "prepared_key_from_intent",
                    "prepared repository key restoration failed",
                )
                .with_source(error),
            )
        })
}

pub(crate) struct RepoEntry {
    pub(crate) state: PdsState<RepoBlockStore>,
}

#[derive(Debug, Clone)]
pub(crate) struct RepoBlockStore {
    base: crate::persistent_state::SharedBlockStore,
    pending: PendingRepositoryBlocks,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PendingRepositoryBlocks {
    blocks: BTreeMap<String, Vec<u8>>,
}

impl PendingRepositoryBlocks {
    fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.blocks
            .iter()
            .map(|(cid, bytes)| (cid.as_str(), bytes.as_slice()))
    }
}

impl BlockStore for PendingRepositoryBlocks {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        Ok(self.blocks.get(cid.as_str()).cloned())
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        self.blocks.insert(cid.as_str().to_owned(), data);
        Ok(())
    }
}

impl BlockStore for RepoBlockStore {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        self.pending.read_block(cid).and_then(|value| match value {
            Some(bytes) => Ok(Some(bytes)),
            None => self.base.read_block(cid),
        })
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        self.pending.write_block(cid, data)
    }
}

impl RepoBlockStore {
    pub(crate) fn new(base: crate::persistent_state::SharedBlockStore) -> Self {
        Self {
            base,
            pending: PendingRepositoryBlocks::default(),
        }
    }

    pub(crate) fn pending_blocks(&self) -> BTreeMap<String, crate::persistent_state::StoredBlock> {
        self.pending
            .iter()
            .map(|(cid, bytes)| {
                (
                    cid.to_owned(),
                    crate::persistent_state::StoredBlock {
                        codec: crate::persistent_state::StoredBlockCodec::DagCbor,
                        bytes: bytes.to_vec(),
                    },
                )
            })
            .collect()
    }

    pub(crate) fn flush_pending(&mut self) -> Result<(), ServerFailure> {
        let writes = self
            .pending
            .iter()
            .map(|(cid, bytes)| {
                Cid::new(cid)
                    .map(|cid| (cid, bytes.to_vec()))
                    .map_err(|err| {
                        ServerFailure::new("flush_pending", "pending block CID is invalid")
                            .with_subject(cid)
                            .with_source(err)
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        for (cid, bytes) in writes {
            self.base.write_block(cid, bytes).map_err(|err| {
                ServerFailure::new("flush_pending", "pending block write failed").with_source(err)
            })?;
        }
        self.pending = PendingRepositoryBlocks::default();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn corrupt_pending_block(&mut self, cid: &Cid) {
        self.pending
            .blocks
            .insert(cid.as_str().to_owned(), b"invalid closure block".to_vec());
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RepositoryFailureInjection {
    CorruptPendingCommit,
}

pub(crate) fn compute_blob_cid(data: &[u8]) -> Result<Cid, ContentHashFailure> {
    let binary = neco_atproto_repo::cid_bridge::compute_cid(Codec::Raw, data)
        .map_err(ContentHashFailure::Cid)?;
    neco_atproto_repo::binary_cid_to_core(&binary).map_err(ContentHashFailure::Cid)
}

pub(crate) fn session_store_key(token: &str) -> Result<String, ContentHashFailure> {
    crate::content_hash::sha256_hex(token.as_bytes())
}

fn hex_nibble(nibble: u8) -> char {
    match nibble & 0x0f {
        0..=9 => (b'0' + (nibble & 0x0f)) as char,
        n => (b'a' + (n - 10)) as char,
    }
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(hex_nibble(byte >> 4));
        out.push(hex_nibble(*byte));
    }
    out
}

pub type PdsEventBus = EventBus<UnboundedEventChannel<SubscribeReposFrame>>;
pub(crate) type BoxResponseFuture =
    Pin<Box<dyn Future<Output = neco_atproto_server_core::http_host::Response> + Send + 'static>>;
pub type PdsGetRouteHandler =
    Arc<dyn Fn(neco_atproto_server_core::http_host::Request) -> BoxResponseFuture + Send + Sync>;

pub(crate) fn build_event_bus(capacity: usize) -> PdsEventBus {
    EventBus::new(UnboundedEventChannel::new(), capacity)
}

pub struct PdsCore {
    pub(crate) contracts: Arc<crate::contracts::PdsContracts>,
    pub(crate) server_did: Did,
    pub(crate) pds_endpoint: String,
    pub(crate) available_user_domains: Vec<String>,
    pub(crate) contact_email: Option<String>,
    pub(crate) repos: HashMap<String, RepoEntry>,
    pub(crate) pending_account_keys: HashMap<String, PendingAccountRepositoryKey>,
    pub(crate) reserved_signing_keys: HashMap<String, crate::signing::PreparedRepositoryKey>,
    pub(crate) store: PdsStoreAdapter,
    #[cfg(test)]
    pub(crate) repository_failure_injection: Option<RepositoryFailureInjection>,
    pub(crate) token_issuer: PdsTokenIssuer,
    pub(crate) plc_signer: Option<Arc<dyn PlcSigner + Send + Sync>>,
    pub(crate) plc_directory: Option<Arc<dyn crate::plc_directory::PlcDirectoryPort>>,
    pub(crate) identity_resolver: Option<Arc<std::sync::Mutex<dyn IdentityResolver + Send>>>,
    pub(crate) repository_signing: crate::signing::RepositorySigningService,
    pub(crate) email_token_delivery: Option<Arc<dyn crate::account::EmailTokenDeliveryPort>>,
    pub(crate) event_bus: Option<Arc<PdsEventBus>>,
    pub(crate) admin_config: crate::admin::AdminConfig,
    pub(crate) extensions: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
}

fn lock_resolver<'a>(
    resolver: &'a std::sync::Mutex<dyn IdentityResolver + Send + 'static>,
) -> Result<std::sync::MutexGuard<'a, dyn IdentityResolver + Send + 'static>, PdsContextError> {
    match resolver.lock() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => {
            drop(poisoned);
            Err(PdsContextError::Internal(ServerFailure::new(
                "generate_plc_did",
                "identity resolver mutex poisoned",
            )))
        }
    }
}

impl PdsCore {
    #[cfg(test)]
    pub(crate) fn prepare_test_account_key(&mut self, did: &Did) -> Result<(), PdsContextError> {
        let prepared = self
            .repository_signing
            .prepare_account_key()
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "prepare_test_account_key",
                        "repository key preparation failed",
                    )
                    .with_source(error),
                )
            })?;
        let multibase = prepared
            .public_key()
            .did_key()
            .strip_prefix("did:key:")
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "prepare_test_account_key",
                    "prepared did:key is invalid",
                ))
            })?
            .to_owned();
        let raw = serde_json::json!({
            "id": did.as_str(),
            "verificationMethod": [{
                "id": format!("{}#atproto", did.as_str()),
                "type": "Multikey",
                "controller": did.as_str(),
                "publicKeyMultibase": multibase,
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": self.pds_endpoint,
            }],
        });
        let document = neco_atproto_identity::document::decode_did_document(
            did,
            &serde_json::to_vec(&raw).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "prepare_test_account_key",
                        "test DID document encoding failed",
                    )
                    .with_source(error),
                )
            })?,
            "pds-test",
            neco_atproto_identity::types::SourceKind::Plc,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "prepare_test_account_key",
                    "test DID document decoding failed",
                )
                .with_source(error),
            )
        })?;
        self.pending_account_keys.insert(
            did.as_str().to_owned(),
            PendingAccountRepositoryKey {
                prepared,
                document,
                durable_genesis: false,
                intent: None,
            },
        );
        Ok(())
    }

    pub(crate) fn decode_account_bytes(bytes: &[u8]) -> Result<Account, PdsContextError> {
        let value = crate::contracts::parse_exact_json_bytes(bytes).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("decode_account_bytes", "account decoding failed")
                    .with_source(error),
            )
        })?;
        let did = value
            .get("did")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "decode_account_bytes",
                    "persistent account DID is absent",
                ))
            })
            .and_then(|value| {
                Did::new(value).map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "decode_account_bytes",
                            "persistent account DID is invalid",
                        )
                        .with_source(cause),
                    )
                })
            })?;
        let handle = value
            .get("handle")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "decode_account_bytes",
                    "persistent account handle is absent",
                ))
            })
            .and_then(|value| {
                Handle::new(value).map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "decode_account_bytes",
                            "persistent account handle is invalid",
                        )
                        .with_source(cause),
                    )
                })
            })?;
        let password_hash = value
            .get("passwordHash")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "decode_account_bytes",
                    "persistent account password hash is absent",
                ))
            })?
            .to_owned();
        let email = value
            .get("email")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let indexed_at = value
            .get("indexedAt")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "decode_account_bytes",
                    "persistent account indexedAt is absent",
                ))
            })
            .and_then(|raw| {
                neco_atproto_core::Datetime::new(raw)
                    .map(|_| raw.to_owned())
                    .map_err(|cause| {
                        PdsContextError::Internal(
                            ServerFailure::new(
                                "decode_account_bytes",
                                "persistent account indexedAt is invalid",
                            )
                            .with_source(cause),
                        )
                    })
            })?;
        let raw_json: serde_json::Value = serde_json::from_slice(bytes).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("decode_account_bytes", "account JSON decoding failed")
                    .with_source(error),
            )
        })?;
        let declaration: crate::account_lifecycle::AccountDeclaration =
            serde_json::from_value(raw_json.get("stateDeclaration").cloned().ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "decode_account_bytes",
                    "persistent account stateDeclaration is absent",
                ))
            })?)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "decode_account_bytes",
                        "persistent account stateDeclaration decoding failed",
                    )
                    .with_source(error),
                )
            })?;
        if declaration.did != did {
            return Err(PdsContextError::Internal(ServerFailure::new(
                "decode_account_bytes",
                "persistent account stateDeclaration DID differs",
            )));
        }
        let availability =
            crate::account_lifecycle::derive_availability(&declaration).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "decode_account_bytes",
                        "persistent account stateDeclaration validation failed",
                    )
                    .with_source(error),
                )
            })?;
        let credentials_revoked = declaration.deleted_at.is_some();
        Ok(Account {
            did,
            handle,
            email,
            indexed_at,
            password_hash,
            declaration,
            credentials_revoked,
            availability,
        })
    }

    pub(crate) fn authenticate_account_credentials(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<Account, PdsError> {
        let account = if identifier.starts_with("did:") {
            let did =
                Did::new(identifier.to_owned()).map_err(|err| PdsError::InvalidCredentials {
                    source: Some(Box::new(err)),
                })?;
            self.load_account(did.as_str()).map_err(|err| {
                PdsError::Internal(
                    ServerFailure::new("authenticate_account_credentials", "account lookup failed")
                        .with_source(err),
                )
            })?
        } else {
            let handle = Handle::new(identifier).map_err(|err| PdsError::InvalidCredentials {
                source: Some(Box::new(err)),
            })?;
            self.load_account_by_handle(handle.as_str())
                .map_err(|err| {
                    PdsError::Internal(
                        ServerFailure::new(
                            "authenticate_account_credentials",
                            "handle lookup failed",
                        )
                        .with_source(err),
                    )
                })?
        };
        let account = account.ok_or(PdsError::InvalidCredentials { source: None })?;
        if account.credentials_revoked
            || !account.availability.is_available()
            || account.availability.policy() != crate::account::AccountStatusPolicy::Normal
            || !crate::api::pds_password_verify(&account.password_hash, password.as_bytes())
        {
            return Err(PdsError::InvalidCredentials { source: None });
        }
        Ok(account)
    }

    pub(crate) fn load_account(&self, did: &str) -> Result<Option<Account>, PdsContextError> {
        let Some(bytes) = self.store.get_account_by_did(did).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("load_account", "account loading failed").with_source(error),
            )
        })?
        else {
            return Ok(None);
        };
        Self::decode_account_bytes(&bytes).map(Some)
    }

    pub(crate) fn load_account_by_handle(
        &self,
        handle: &str,
    ) -> Result<Option<Account>, PdsContextError> {
        let Some(did) = self
            .store
            .resolve_handle(handle)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("load_account_by_handle", "handle lookup failed")
                        .with_source(error),
                )
            })?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        self.load_account(&did)
    }

    pub(crate) fn authorize_repository_write(
        &mut self,
        bearer_did: &Did,
        repository_did: &Did,
        actor_capability_identity: &str,
    ) -> Result<(), PdsContextError> {
        let receipt = self
            .repository_signing
            .authorize_public_write(bearer_did, repository_did, actor_capability_identity)
            .map_err(|err| {
                PdsContextError::ForbiddenWithSource(
                    ServerFailure::new(
                        "authorize_repository_write",
                        "repository write authorization failed",
                    )
                    .with_source(err),
                )
            })?;
        let bytes = receipt.encode().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "authorize_repository_write",
                    "repository authority receipt encoding failed",
                )
                .with_source(error),
            )
        })?;
        let intent = crate::write_transaction::session::AuthorityReceiptIntent {
            did: repository_did.clone(),
            key_identity: receipt.key_identity.clone(),
            receipt_bytes: bytes,
        };
        self.store
            .transact(
                crate::write_transaction::Operation::AuthorityReceipt,
                crate::write_transaction::TransactionTarget::Repo(repository_did.clone()),
                |view| crate::write_transaction::session::decide_authority_receipt(view, &intent),
            )
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "authorize_repository_write",
                        "repository authority persistence failed",
                    )
                    .with_source(error),
                )
            })?;
        Ok(())
    }

    pub(crate) fn new_with_store(
        server_did: Did,
        pds_endpoint: String,
        token_issuer: PdsTokenIssuer,
        store: PdsStoreAdapter,
        repository_signing: crate::signing::RepositorySigningService,
        contracts: Arc<crate::contracts::PdsContracts>,
    ) -> Result<Self, PdsError> {
        for intent in store.all_pending_plc_geneses().map_err(|error| {
            PdsError::Internal(
                ServerFailure::new("new_with_store", "pending PLC genesis loading failed")
                    .with_source(error),
            )
        })? {
            let account_exists = store
                .get_account_by_did(&intent.did)
                .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("new_with_store", "pending PLC account check failed")
                            .with_source(error),
                    )
                })?
                .is_some();
            crate::persistent_state::validate_pending_plc_genesis(
                &intent.handle,
                &intent,
                account_exists,
            )
            .map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("new_with_store", "pending PLC genesis validation failed")
                        .with_source(error),
                )
            })?;
            let prepared = prepared_key_from_intent(&intent).map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new(
                        "new_with_store",
                        "pending repository key restoration failed",
                    )
                    .with_source(error),
                )
            })?;
            repository_signing
                .validate_prepared_account_key(&prepared)
                .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new(
                            "new_with_store",
                            "pending PLC genesis prepared key verification failed",
                        )
                        .with_source(error),
                    )
                })?;
            if intent.stage == crate::persistent_state::PlcGenesisStage::KeyBound {
                repository_signing
                    .validate_bound_account_key(
                        &Did::new(&intent.did).map_err(|cause| {
                            PdsError::Internal(
                                ServerFailure::new("new_with_store", "pending PLC DID is invalid")
                                    .with_source(cause),
                            )
                        })?,
                        intent.bound_key_identity.as_deref().ok_or_else(|| {
                            PdsError::Internal(ServerFailure::new(
                                "new_with_store",
                                "pending bound key Identity is absent",
                            ))
                        })?,
                    )
                    .map_err(|error| {
                        PdsError::Internal(
                            ServerFailure::new(
                                "new_with_store",
                                "pending PLC genesis bound key verification failed",
                            )
                            .with_source(error),
                        )
                    })?;
            }
        }
        for bytes in store.all_accounts().map_err(|error| {
            PdsError::Internal(
                ServerFailure::new("new_with_store", "account loading failed").with_source(error),
            )
        })? {
            let _account = Self::decode_account_bytes(&bytes).map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("new_with_store", "account decoding failed")
                        .with_source(error),
                )
            })?;
            let _authority = crate::signing::PersistentRepositoryAuthorityPort::decode_account(
                &bytes,
            )
            .map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("new_with_store", "account authority decoding failed")
                        .with_source(error),
                )
            })?;
        }
        let mut repos = HashMap::new();
        {
            let shared_blocks = store.shared_blocks().map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("new_with_store", "repository state lock failed")
                        .with_source(error),
                )
            })?;
            let raw_heads = store
                .read(|view| view.list_kv(crate::storage_ports::TABLE_REPO_HEADS))
                .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("new_with_store", "repository state lock failed")
                            .with_source(error),
                    )
                })?
                .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("new_with_store", "repository heads loading failed")
                            .with_source(error),
                    )
                })?;
            let mut repo_heads = BTreeMap::new();
            for (did, bytes) in raw_heads {
                let head: crate::persistent_state::RepoHead = serde_json::from_slice(&bytes)
                    .map_err(|error| {
                        PdsError::Internal(
                            ServerFailure::new("new_with_store", "repository heads loading failed")
                                .with_source(error),
                        )
                    })?;
                repo_heads.insert(did, head);
            }
            for (did, head) in repo_heads {
                let cid = Cid::new(&head.commit_cid).map_err(|cause| {
                    PdsError::Internal(
                        ServerFailure::new("new_with_store", "persistent head CID is invalid")
                            .with_source(cause),
                    )
                })?;
                let bytes = shared_blocks
                    .read_block(&cid)
                    .map_err(|error| {
                        PdsError::Internal(
                            ServerFailure::new("new_with_store", "commit block reading failed")
                                .with_source(error),
                        )
                    })?
                    .ok_or_else(|| {
                        PdsError::Internal(ServerFailure::new(
                            "new_with_store",
                            "persistent commit block is absent",
                        ))
                    })?;
                let commit = CommitData::decode(&bytes).map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("new_with_store", "commit decoding failed")
                            .with_source(error),
                    )
                })?;
                let manager = CommitManager::new(
                    RepoBlockStore::new(shared_blocks.clone()),
                    &did,
                    Some((cid, commit)),
                );
                repos.insert(
                    did.clone(),
                    RepoEntry {
                        state: PdsState::new(
                            manager,
                            Box::new(repository_signing.signer(Did::new(did.clone()).map_err(
                                |cause| {
                                    PdsError::Internal(
                                        ServerFailure::new(
                                            "new_with_store",
                                            "persistent repository DID is invalid",
                                        )
                                        .with_source(cause),
                                    )
                                },
                            )?)),
                        ),
                    },
                );
            }
        }
        Ok(Self {
            contracts,
            server_did,
            pds_endpoint,
            available_user_domains: Vec::new(),
            contact_email: None,
            repos,
            pending_account_keys: HashMap::new(),
            reserved_signing_keys: HashMap::new(),
            store,
            #[cfg(test)]
            repository_failure_injection: None,
            token_issuer,
            plc_signer: None,
            plc_directory: None,
            identity_resolver: None,
            repository_signing,
            email_token_delivery: None,
            event_bus: None,
            admin_config: crate::admin::AdminConfig::default(),
            extensions: HashMap::new(),
        })
    }

    pub(crate) fn verify_repository_startup(&self) -> Result<(), PdsError> {
        let (signing_key_references, did_document_receipts, all_accounts) = self
            .store
            .read(|view| {
                let raw_refs = view.list_kv(crate::storage_ports::TABLE_SIGNING_KEY_REFS)?;
                let mut signing_key_references = BTreeMap::new();
                for (did, bytes) in raw_refs {
                    let value = String::from_utf8(bytes).map_err(|err| {
                        crate::persistent_state::PersistenceFailure::decode_with_source(
                            "decode signing key ref",
                            &did,
                            err,
                        )
                    })?;
                    signing_key_references.insert(did, value);
                }
                let raw_receipts = view.list_kv(crate::storage_ports::TABLE_DID_DOC_RECEIPTS)?;
                let did_document_receipts: BTreeMap<String, Vec<u8>> =
                    raw_receipts.into_iter().collect();
                let all_accounts = view.list_kv(crate::storage_ports::TABLE_ACCOUNTS)?;
                Ok::<_, crate::persistent_state::PersistenceFailure>((
                    signing_key_references,
                    did_document_receipts,
                    all_accounts,
                ))
            })
            .map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("verify_repository_startup", "repository state lock failed")
                        .with_source(error),
                )
            })?
            .map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new(
                        "verify_repository_startup",
                        "hosted accounts loading failed",
                    )
                    .with_source(error),
                )
            })?;
        for (did, account_bytes) in all_accounts {
            let did_value = Did::new(did.clone()).map_err(|cause| {
                PdsError::Internal(
                    ServerFailure::new(
                        "verify_repository_startup",
                        "persistent hosted DID is invalid",
                    )
                    .with_source(cause),
                )
            })?;
            let authority =
                crate::signing::PersistentRepositoryAuthorityPort::decode_account(&account_bytes)
                    .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new(
                            "verify_repository_startup",
                            "hosted account authority decoding failed",
                        )
                        .with_source(error),
                    )
                })?;
            if !authority.availability.is_available()
                && authority.lifecycle
                    == crate::signing::RepositoryLifecycleState::EmbeddedPdsInactive
                && !signing_key_references.contains_key(&did)
                && !did_document_receipts.contains_key(&did)
            {
                continue;
            }
            self.repository_signing
                .verify_startup(
                    &did_value,
                    signing_key_references.get(&did).map(String::as_str),
                    did_document_receipts.get(&did).map(Vec::as_slice),
                )
                .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new(
                            "verify_repository_startup",
                            "repository authority startup verification failed",
                        )
                        .with_source(error),
                    )
                })?;
        }
        Ok(())
    }

    pub(crate) fn get_or_create_repo(
        &mut self,
        did: &Did,
    ) -> Result<&mut RepoEntry, PdsContextError> {
        let key = did.as_str().to_owned();
        let shared_blocks = self.store.shared_blocks().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "get_or_create_repo",
                    "repository block store loading failed",
                )
                .with_source(error),
            )
        })?;
        let entry = self.repos.entry(key.clone());
        let repo = match entry {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let store = RepoBlockStore::new(shared_blocks);
                let cm = CommitManager::new(store, key.as_str(), None);
                let pds_state =
                    PdsState::new(cm, Box::new(self.repository_signing.signer(did.clone())));
                entry.insert(RepoEntry { state: pds_state })
            }
        };
        Ok(repo)
    }

    pub(crate) fn repo(&self, did: &Did) -> Option<&RepoEntry> {
        self.repos.get(did.as_str())
    }

    pub(crate) fn repo_mut(&mut self, did: &Did) -> Option<&mut RepoEntry> {
        self.repos.get_mut(did.as_str())
    }
}

#[derive(Clone)]
pub(crate) struct PlcGenesisEnv {
    pub(crate) server_did: Did,
    pub(crate) pds_endpoint: String,
    pub(crate) store: PdsStoreAdapter,
    pub(crate) plc_signer: Arc<dyn PlcSigner + Send + Sync>,
    pub(crate) plc_directory: Arc<dyn crate::plc_directory::PlcDirectoryPort>,
    pub(crate) identity_resolver: Arc<std::sync::Mutex<dyn IdentityResolver + Send>>,
    pub(crate) repository_signing: crate::signing::RepositorySigningService,
    pub(crate) invite_code_required: bool,
}

pub(crate) struct PreparedPlcGenesis {
    pub(crate) did: Did,
    pub(crate) handle: Handle,
    pub(crate) intent: crate::persistent_state::PendingPlcGenesis,
    pub(crate) prepared: crate::signing::PreparedRepositoryKey,
    pub(crate) operation: neco_atproto_identity::plc::SignedPlcOperation,
    pub(crate) document: DidDocument,
    pub(crate) newly_prepared: bool,
}

pub(crate) enum SubmitPlcGenesisOutcome {
    Ready,
    PermanentlyRejected { did: Did, status: u16 },
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn transaction_failure_to_pds(
    operation: &'static str,
    condition: &'static str,
    error: crate::write_transaction::TransactionFailure,
) -> PdsContextError {
    PdsContextError::Internal(ServerFailure::new(operation, condition).with_source(error))
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn release_pending_plc_genesis(
    store: &PdsStoreAdapter,
    handle: &Handle,
) -> Result<(), PdsContextError> {
    store
        .transact(
            crate::write_transaction::Operation::PlcGenesis,
            crate::write_transaction::TransactionTarget::Handle(handle.clone()),
            |view| {
                crate::write_transaction::decide_release_pending_plc_genesis(view, handle.as_str())
            },
        )
        .map_err(|error| {
            transaction_failure_to_pds(
                "release_pending_plc_genesis",
                "pending PLC genesis cancellation failed",
                error,
            )
        })?;
    Ok(())
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn release_rejected_plc_genesis(
    store: &PdsStoreAdapter,
    handle: &Handle,
    status: u16,
    observed_at: &str,
) -> Result<(), PdsContextError> {
    store
        .transact(
            crate::write_transaction::Operation::PlcGenesis,
            crate::write_transaction::TransactionTarget::Handle(handle.clone()),
            |view| {
                crate::write_transaction::decide_release_rejected_plc_genesis(
                    view,
                    handle.as_str(),
                    status,
                    observed_at,
                )
            },
        )
        .map_err(|error| {
            transaction_failure_to_pds(
                "release_rejected_plc_genesis",
                "rejected PLC genesis release failed",
                error,
            )
        })?;
    Ok(())
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn restore_prepared_plc_genesis(
    intent: crate::persistent_state::PendingPlcGenesis,
    newly_prepared: bool,
) -> Result<PreparedPlcGenesis, PdsContextError> {
    let handle = Handle::new(&intent.handle).map_err(|cause| {
        PdsContextError::Internal(
            ServerFailure::new(
                "restore_prepared_plc_genesis",
                "pending PLC handle is invalid",
            )
            .with_subject(cause.input())
            .with_source(cause),
        )
    })?;
    let did = Did::new(&intent.did).map_err(|cause| {
        PdsContextError::Internal(
            ServerFailure::new("restore_prepared_plc_genesis", "pending PLC DID is invalid")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })?;
    let prepared = prepared_key_from_intent(&intent)?;
    let operation =
        crate::persistent_state::pending_genesis_operation(&intent).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "restore_prepared_plc_genesis",
                    "PLC genesis restoration failed",
                )
                .with_source(error),
            )
        })?;
    let state = VerifiedPlcState::from_genesis(&operation).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new(
                "restore_prepared_plc_genesis",
                "genesis DID verification failed",
            )
            .with_source(error),
        )
    })?;
    if state.did() != &did {
        return Err(PdsContextError::Internal(ServerFailure::new(
            "restore_prepared_plc_genesis",
            "PLC genesis DID differs from account DID",
        )));
    }
    let document = state.document().map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new(
                "restore_prepared_plc_genesis",
                "genesis DID document derivation failed",
            )
            .with_source(error),
        )
    })?;
    Ok(PreparedPlcGenesis {
        did,
        handle,
        intent,
        prepared,
        operation,
        document,
        newly_prepared,
    })
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn prepare_plc_genesis(
    env: &PlcGenesisEnv,
    handle: &Handle,
    password: &str,
    email: Option<String>,
    invite_code: Option<String>,
) -> Result<PreparedPlcGenesis, PdsContextError> {
    if let Some(existing) = env
        .store
        .pending_plc_genesis(handle.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("prepare_plc_genesis", "pending PLC genesis reading failed")
                    .with_source(error),
            )
        })?
    {
        let account_exists = env
            .store
            .get_account_by_did(&existing.did)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("prepare_plc_genesis", "account lookup failed")
                        .with_source(error),
                )
            })?
            .is_some();
        crate::persistent_state::validate_pending_plc_genesis(
            &existing.handle,
            &existing,
            account_exists,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "prepare_plc_genesis",
                    "pending PLC genesis validation failed",
                )
                .with_source(error),
            )
        })?;
        return restore_prepared_plc_genesis(existing, false);
    }

    if password.is_empty() {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "prepare_plc_genesis",
            "password required",
        )));
    }

    let existing_handle_dids = env.store.resolve_handle(handle.as_str()).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("prepare_plc_genesis", "handle lookup failed").with_source(error),
        )
    })?;
    if !existing_handle_dids.is_empty() {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "prepare_plc_genesis",
            "handle already taken",
        )));
    }

    let password_hash = crate::api::pds_password_hash(password.as_bytes());
    prepare_plc_genesis_with_hash(env, handle, password_hash, email, invite_code)
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn prepare_plc_genesis_with_hash(
    env: &PlcGenesisEnv,
    handle: &Handle,
    password_hash: String,
    email: Option<String>,
    invite_code: Option<String>,
) -> Result<PreparedPlcGenesis, PdsContextError> {
    if let Some(existing) = env
        .store
        .pending_plc_genesis(handle.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("prepare_plc_genesis", "pending PLC genesis reading failed")
                    .with_source(error),
            )
        })?
    {
        let account_exists = env
            .store
            .get_account_by_did(&existing.did)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("prepare_plc_genesis", "account lookup failed")
                        .with_source(error),
                )
            })?
            .is_some();
        crate::persistent_state::validate_pending_plc_genesis(
            &existing.handle,
            &existing,
            account_exists,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "prepare_plc_genesis",
                    "pending PLC genesis validation failed",
                )
                .with_source(error),
            )
        })?;
        return restore_prepared_plc_genesis(existing, false);
    }

    let prepared = env
        .repository_signing
        .prepare_account_key()
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("prepare_plc_genesis", "repository key preparation failed")
                    .with_source(error),
            )
        })?;
    let repository_did_key = prepared.public_key().did_key();
    let genesis = PlcOperationBuilder::new()
        .rotation_key(env.plc_signer.did_key())
        .verification_method("atproto", &repository_did_key)
        .handle(handle)
        .pds_endpoint(&env.pds_endpoint)
        .build_genesis()
        .and_then(|unsigned| unsigned.sign_genesis(env.plc_signer.as_ref()));
    let operation = match genesis {
        Ok(value) => value,
        Err(error) => {
            let _ = env.repository_signing.discard_account_key(&prepared);
            return Err(PdsContextError::Internal(
                ServerFailure::new("prepare_plc_genesis", "PLC genesis creation failed")
                    .with_source(error),
            ));
        }
    };
    let did_str = match operation.genesis_did() {
        Some(did) => did.as_str().to_owned(),
        None => {
            let _ = env.repository_signing.discard_account_key(&prepared);
            return Err(PdsContextError::Internal(ServerFailure::new(
                "prepare_plc_genesis",
                "PLC genesis DID is absent",
            )));
        }
    };
    let sig = match operation
        .raw()
        .get("sig")
        .and_then(necoherence::exact_json::JsonValue::as_str)
    {
        Some(sig) => sig.to_owned(),
        None => {
            let _ = env.repository_signing.discard_account_key(&prepared);
            return Err(PdsContextError::Internal(ServerFailure::new(
                "prepare_plc_genesis",
                "PLC genesis signature is absent",
            )));
        }
    };
    let intent_id = match crate::persistent_state::compute_plc_genesis_intent_id(&operation) {
        Ok(intent_id) => intent_id,
        Err(error) => {
            let _ = env.repository_signing.discard_account_key(&prepared);
            return Err(PdsContextError::Internal(
                ServerFailure::new(
                    "prepare_plc_genesis",
                    "PLC genesis intent ID computation failed",
                )
                .with_source(error),
            ));
        }
    };
    let candidate_intent = crate::persistent_state::PendingPlcGenesis {
        did: did_str,
        handle: handle.as_str().to_owned(),
        pds_endpoint: env.pds_endpoint.clone(),
        rotation_did_key: env.plc_signer.did_key().to_owned(),
        preparation_identity: prepared.preparation_identity().to_owned(),
        repository_did_key,
        signature: sig,
        stage: crate::persistent_state::PlcGenesisStage::Prepared,
        bound_key_identity: None,
        email,
        password_hash,
        invite_code: invite_code.clone(),
        intent_id,
    };
    let reserved_at = match crate::http::rfc3339_now() {
        Ok(now) => now,
        Err(err) => {
            let _ = env.repository_signing.discard_account_key(&prepared);
            return Err(PdsContextError::Internal(err));
        }
    };
    let admission = crate::admin::InviteAdmission::from_settings(
        env.invite_code_required,
        invite_code.as_deref(),
    );
    let outcome = match env.store.transact(
        crate::write_transaction::Operation::PlcGenesis,
        crate::write_transaction::TransactionTarget::Handle(handle.clone()),
        |view| {
            crate::write_transaction::decide_prepare_plc_genesis(
                view,
                &candidate_intent,
                &admission,
                &reserved_at,
            )
        },
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            let _ = env.repository_signing.discard_account_key(&prepared);
            return Err(PdsContextError::Internal(
                ServerFailure::new(
                    "prepare_plc_genesis",
                    "pending PLC genesis persistence failed",
                )
                .with_source(error),
            ));
        }
    };
    match outcome {
        crate::write_transaction::Outcome::Admit(Some(existing)) => {
            let _ = env.repository_signing.discard_account_key(&prepared);
            restore_prepared_plc_genesis(existing, false)
        }
        crate::write_transaction::Outcome::Admit(None) => {
            crash_account_creation_at("PreparedStored");
            let stored = match env
                .store
                .pending_plc_genesis(handle.as_str())
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "prepare_plc_genesis",
                            "prepared PLC genesis reload failed",
                        )
                        .with_source(error),
                    )
                })? {
                Some(stored) => stored,
                None => candidate_intent,
            };
            let did = Did::new(stored.did.clone()).map_err(|cause| {
                let _ = env.repository_signing.discard_account_key(&prepared);
                PdsContextError::Internal(
                    ServerFailure::new("prepare_plc_genesis", "invalid generated did")
                        .with_subject(stored.did.clone())
                        .with_source(cause),
                )
            })?;
            let state = VerifiedPlcState::from_genesis(&operation).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("prepare_plc_genesis", "genesis DID verification failed")
                        .with_source(error),
                )
            })?;
            if state.did() != &did {
                return Err(PdsContextError::Internal(ServerFailure::new(
                    "prepare_plc_genesis",
                    "PLC genesis DID differs from account DID",
                )));
            }
            let document = state.document().map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "prepare_plc_genesis",
                        "genesis DID document derivation failed",
                    )
                    .with_source(error),
                )
            })?;
            Ok(PreparedPlcGenesis {
                did,
                handle: handle.clone(),
                intent: stored,
                prepared,
                operation,
                document,
                newly_prepared: true,
            })
        }
        crate::write_transaction::Outcome::Refuse(refusal) => {
            let _ = env.repository_signing.discard_account_key(&prepared);
            Err(match refusal {
                crate::write_transaction::Refusal::AccountExists { .. } => {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "prepare_plc_genesis",
                        "account already exists",
                    ))
                }
                crate::write_transaction::Refusal::HandleTaken { .. } => {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "prepare_plc_genesis",
                        "handle already taken",
                    ))
                }
                crate::write_transaction::Refusal::InviteRefused { rejection, .. } => {
                    PdsContextError::InvalidInviteCode(rejection)
                }
            })
        }
    }
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn advance_plc_stage(
    store: &PdsStoreAdapter,
    handle: &Handle,
    stage: crate::persistent_state::PlcGenesisStage,
    bound_key_identity: Option<String>,
) -> Result<(), PdsContextError> {
    store
        .transact(
            crate::write_transaction::Operation::PlcGenesis,
            crate::write_transaction::TransactionTarget::Handle(handle.clone()),
            |view| {
                crate::write_transaction::decide_advance_pending_plc_genesis(
                    view,
                    &crate::write_transaction::AdvancePendingPlcGenesisIntent {
                        handle: handle.as_str().to_owned(),
                        stage: stage.clone(),
                        bound_key_identity: bound_key_identity.clone(),
                    },
                )
            },
        )
        .map_err(|error| {
            transaction_failure_to_pds(
                "advance_plc_stage",
                "PLC genesis stage persistence failed",
                error,
            )
        })?;
    Ok(())
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn stage_label(stage: &crate::persistent_state::PlcGenesisStage) -> &'static str {
    match stage {
        crate::persistent_state::PlcGenesisStage::Prepared => "Prepared",
        crate::persistent_state::PlcGenesisStage::Submitted => "Submitted",
        crate::persistent_state::PlcGenesisStage::Observed => "Observed",
        crate::persistent_state::PlcGenesisStage::KeyBound => "KeyBound",
    }
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn submit_plc_genesis(
    env: &PlcGenesisEnv,
    ctx: &mut PreparedPlcGenesis,
    is_recovery: bool,
) -> Result<SubmitPlcGenesisOutcome, PdsContextError> {
    if ctx.intent.stage == crate::persistent_state::PlcGenesisStage::Prepared {
        if !is_recovery && ctx.newly_prepared && fail_account_creation_at("ReservedBeforeSubmit") {
            release_pending_plc_genesis(&env.store, &ctx.handle)?;
            let _ = env.repository_signing.discard_account_key(&ctx.prepared);
            return Err(PdsContextError::Internal(ServerFailure::new(
                "submit_plc_genesis",
                "account creation cancelled before PLC submission",
            )));
        }

        let op_cid = ctx.operation.cid().as_str().to_owned();
        let mut already_recorded = false;
        if is_recovery || !ctx.newly_prepared {
            let cids = env.plc_directory.audit_cids(&ctx.did).map_err(|cause| {
                PdsContextError::Internal(
                    ServerFailure::new("submit_plc_genesis", "PLC audit log lookup failed")
                        .with_subject(format!(
                            "stage={} handle={} did={}",
                            stage_label(&ctx.intent.stage),
                            ctx.handle.as_str(),
                            ctx.did.as_str()
                        ))
                        .with_source(cause),
                )
            })?;
            if cids.iter().any(|cid| cid == &op_cid) {
                already_recorded = true;
            }
        }

        if !already_recorded {
            pause_at(PausePoint::PlcSubmitting);
            if let Err(submit_error) = env.plc_directory.submit_operation(&ctx.did, &ctx.operation)
            {
                if !is_recovery && ctx.newly_prepared {
                    return Err(PdsContextError::Internal(
                        ServerFailure::new("submit_plc_genesis", "PLC genesis submission failed")
                            .with_subject(format!(
                                "stage={} handle={} did={}",
                                stage_label(&ctx.intent.stage),
                                ctx.handle.as_str(),
                                ctx.did.as_str()
                            ))
                            .with_source(submit_error),
                    ));
                }
                match crate::plc_directory::classify_submission_failure(&submit_error) {
                    crate::plc_directory::SubmissionOutcome::Permanent { status } => {
                        let second_cids =
                            env.plc_directory.audit_cids(&ctx.did).map_err(|cause| {
                                PdsContextError::Internal(
                                    ServerFailure::new(
                                        "submit_plc_genesis",
                                        "PLC second audit observation failed",
                                    )
                                    .with_subject(format!(
                                        "stage={} handle={} did={}",
                                        stage_label(&ctx.intent.stage),
                                        ctx.handle.as_str(),
                                        ctx.did.as_str()
                                    ))
                                    .with_source(cause),
                                )
                            })?;
                        if second_cids.iter().any(|cid| cid == &op_cid) {
                            already_recorded = true;
                        } else {
                            let observed_at =
                                crate::http::rfc3339_now().map_err(PdsContextError::Internal)?;
                            release_rejected_plc_genesis(
                                &env.store,
                                &ctx.handle,
                                status,
                                &observed_at,
                            )?;
                            let _ = env.repository_signing.discard_account_key(&ctx.prepared);
                            return Ok(SubmitPlcGenesisOutcome::PermanentlyRejected {
                                did: ctx.did.clone(),
                                status,
                            });
                        }
                    }
                    crate::plc_directory::SubmissionOutcome::Transient => {
                        return Err(PdsContextError::Internal(
                            ServerFailure::new(
                                "submit_plc_genesis",
                                "PLC genesis transient submission failure",
                            )
                            .with_subject(format!(
                                "stage={} handle={} did={}",
                                stage_label(&ctx.intent.stage),
                                ctx.handle.as_str(),
                                ctx.did.as_str()
                            ))
                            .with_source(submit_error),
                        ));
                    }
                }
            }
            if !already_recorded {
                crash_account_creation_at("SubmitPublishedBeforeStage");
            }
        }

        advance_plc_stage(
            &env.store,
            &ctx.handle,
            crate::persistent_state::PlcGenesisStage::Submitted,
            None,
        )?;
        ctx.intent.stage = crate::persistent_state::PlcGenesisStage::Submitted;
        crash_account_creation_at("SubmittedStored");
    }

    if ctx.intent.stage == crate::persistent_state::PlcGenesisStage::Submitted {
        let observed = {
            let mut guard = lock_resolver(env.identity_resolver.as_ref())?;
            guard.resolve_did(&ctx.did)
        }
        .map_err(|observation_error| {
            PdsContextError::Internal(
                ServerFailure::new("submit_plc_genesis", "PLC publication observation failed")
                    .with_subject(format!(
                        "stage={} handle={} did={}",
                        stage_label(&ctx.intent.stage),
                        ctx.handle.as_str(),
                        ctx.did.as_str()
                    ))
                    .with_source(PlcPublicationFailure {
                        submission: None,
                        observation: observation_error,
                    }),
            )
        })?;
        crash_account_creation_at("ObservationBeforeStage");
        if observed.raw() != ctx.document.raw() {
            return Err(PdsContextError::Internal(
                ServerFailure::new(
                    "submit_plc_genesis",
                    "observed PLC genesis document differs from submitted operation",
                )
                .with_subject(format!(
                    "stage={} handle={} did={}",
                    stage_label(&ctx.intent.stage),
                    ctx.handle.as_str(),
                    ctx.did.as_str()
                )),
            ));
        }
        advance_plc_stage(
            &env.store,
            &ctx.handle,
            crate::persistent_state::PlcGenesisStage::Observed,
            None,
        )?;
        ctx.intent.stage = crate::persistent_state::PlcGenesisStage::Observed;
        crash_account_creation_at("ObservedStored");
    }

    Ok(SubmitPlcGenesisOutcome::Ready)
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn commit_account_creation(
    env: &PlcGenesisEnv,
    ctx: &PreparedPlcGenesis,
    manager: CommitManager<RepoBlockStore>,
) -> Result<crate::account_creation::CreatedRepository, PdsContextError> {
    let invite_settlement = match &ctx.intent.invite_code {
        Some(code) => crate::write_transaction::InviteSettlement::Reserved { code: code.clone() },
        None => crate::write_transaction::InviteSettlement::None,
    };
    crate::account::commit_prepared_account(
        &env.store,
        &env.repository_signing,
        &env.server_did,
        &env.pds_endpoint,
        &ctx.did,
        &ctx.handle,
        ctx.intent.email.clone(),
        ctx.intent.password_hash.clone(),
        ctx.prepared.clone(),
        ctx.document.clone(),
        true,
        ctx.intent.stage == crate::persistent_state::PlcGenesisStage::KeyBound,
        manager,
        invite_settlement,
        Some(ctx.intent.intent_id.as_str()),
    )
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn recover_pending_plc_geneses(core: &mut PdsCore) -> Result<(), PdsError> {
    let intents = core.store.all_pending_plc_geneses().map_err(|error| {
        PdsError::Internal(
            ServerFailure::new(
                "recover_pending_plc_geneses",
                "pending PLC genesis loading failed",
            )
            .with_source(error),
        )
    })?;
    if intents.is_empty() {
        return Ok(());
    }
    let env = core.plc_genesis_env().map_err(|error| match error {
        PdsContextError::Internal(failure) => PdsError::Internal(failure),
        other => PdsError::Internal(
            ServerFailure::new("recover_pending_plc_geneses", "PLC recovery setup failed")
                .with_source(other),
        ),
    })?;
    for intent in intents {
        let intent_handle = intent.handle.clone();
        let intent_did = intent.did.clone();
        let intent_stage = stage_label(&intent.stage);
        let subject = format!("stage={intent_stage} handle={intent_handle} did={intent_did}");
        let account_exists = core
            .store
            .get_account_by_did(&intent.did)
            .map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("recover_pending_plc_geneses", "account lookup failed")
                        .with_subject(&subject)
                        .with_source(error),
                )
            })?
            .is_some();
        crate::persistent_state::validate_pending_plc_genesis(
            &intent.handle,
            &intent,
            account_exists,
        )
        .map_err(|error| {
            PdsError::Internal(
                ServerFailure::new(
                    "recover_pending_plc_geneses",
                    "pending PLC genesis validation failed",
                )
                .with_subject(&subject)
                .with_source(error),
            )
        })?;
        let mut ctx = restore_prepared_plc_genesis(intent, false).map_err(|error| {
            PdsError::Internal(
                ServerFailure::new(
                    "recover_pending_plc_geneses",
                    "pending PLC genesis restoration failed",
                )
                .with_subject(&subject)
                .with_source(error),
            )
        })?;
        match submit_plc_genesis(&env, &mut ctx, true) {
            Ok(SubmitPlcGenesisOutcome::PermanentlyRejected { .. }) => continue,
            Ok(SubmitPlcGenesisOutcome::Ready) => {}
            Err(error) => {
                return Err(PdsError::Internal(
                    ServerFailure::new(
                        "recover_pending_plc_geneses",
                        "pending PLC genesis recovery failed",
                    )
                    .with_subject(&subject)
                    .with_source(error),
                ));
            }
        }
        let manager = core
            .get_or_create_repo(&ctx.did)
            .map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new(
                        "recover_pending_plc_geneses",
                        "repository state setup failed",
                    )
                    .with_subject(&subject)
                    .with_source(error),
                )
            })?
            .state
            .commit_manager()
            .clone();
        let repository = commit_account_creation(&env, &ctx, manager).map_err(|error| {
            PdsError::Internal(
                ServerFailure::new(
                    "recover_pending_plc_geneses",
                    "pending PLC genesis commit failed",
                )
                .with_subject(&subject)
                .with_source(error),
            )
        })?;
        core.get_or_create_repo(&ctx.did)
            .map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new(
                        "recover_pending_plc_geneses",
                        "repository manager restore failed",
                    )
                    .with_subject(&subject)
                    .with_source(error),
                )
            })?
            .state
            .restore_commit_manager(repository.manager);
    }
    Ok(())
}

impl PdsCore {
    pub(crate) fn plc_genesis_env(&self) -> Result<PlcGenesisEnv, PdsContextError> {
        let plc_signer = self.plc_signer.clone().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new(
                "plc_genesis_env",
                "PLC signer not configured",
            ))
        })?;
        let plc_directory = self.plc_directory.clone().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new(
                "plc_genesis_env",
                "PLC directory not configured",
            ))
        })?;
        let identity_resolver = self.identity_resolver.clone().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new(
                "plc_genesis_env",
                "identity resolver not configured",
            ))
        })?;
        Ok(PlcGenesisEnv {
            server_did: self.server_did.clone(),
            pds_endpoint: self.pds_endpoint.clone(),
            store: self.store.clone(),
            plc_signer,
            plc_directory,
            identity_resolver,
            repository_signing: self.repository_signing.clone(),
            invite_code_required: self.admin_config.invite_code_required,
        })
    }

    pub(crate) fn issue_session_pair_for_did_str(
        &mut self,
        did: &str,
    ) -> Result<(String, String), PdsContextError> {
        let access_jwt = self
            .token_issuer
            .issue_access(did, AuthScope::Full)
            .map_err(|e| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "issue_session_pair_for_did_str",
                        "access token issuance failed",
                    )
                    .with_source(e),
                )
            })?;
        let refresh_jwt = self.token_issuer.issue_refresh(did).map_err(|e| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "issue_session_pair_for_did_str",
                    "refresh token issuance failed",
                )
                .with_source(e),
            )
        })?;
        let access_key = session_store_key(&access_jwt)
            .map_err(crate::content_hash::internal("session key digest failed"))?;
        let refresh_key = session_store_key(&refresh_jwt)
            .map_err(crate::content_hash::internal("session key digest failed"))?;
        let access_json = JsonValue::Obj(vec![
            ("did".into(), JsonValue::Str(did.to_owned())),
            (
                "pairedTokenHash".into(),
                JsonValue::Str(refresh_key.clone()),
            ),
        ]);
        let refresh_json = JsonValue::Obj(vec![
            ("did".into(), JsonValue::Str(did.to_owned())),
            ("pairedTokenHash".into(), JsonValue::Str(access_key.clone())),
        ]);
        let access_bytes = json_encode(&access_json).map_err(|e| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "issue_session_pair_for_did_str",
                    "access session encoding failed",
                )
                .with_source(e),
            )
        })?;
        let refresh_bytes = json_encode(&refresh_json).map_err(|e| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "issue_session_pair_for_did_str",
                    "refresh session encoding failed",
                )
                .with_source(e),
            )
        })?;
        let did_obj = Did::new(did).map_err(|err| {
            PdsContextError::Internal(
                ServerFailure::new("issue_session_pair_for_did_str", "invalid session DID")
                    .with_source(err),
            )
        })?;
        let intent = crate::write_transaction::session::SessionPairIntent {
            first_hash: access_key,
            first_bytes: access_bytes,
            second_hash: refresh_key,
            second_bytes: refresh_bytes,
        };
        let _ = self
            .store
            .transact(
                crate::write_transaction::Operation::SessionCreation,
                crate::write_transaction::TransactionTarget::Account(did_obj),
                |view| crate::write_transaction::session::decide_session_creation(view, &intent),
            )
            .map_err(crate::store_adapter::transaction_failure_to_persistence)
            .map_err(|e| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "issue_session_pair_for_did_str",
                        "session pair persistence failed",
                    )
                    .with_source(e),
                )
            })?;
        Ok((access_jwt, refresh_jwt))
    }

    pub(crate) fn get_session_json(&self, did: &str) -> Result<JsonValue, PdsContextError> {
        let did_obj = Did::new(did).map_err(|err| {
            PdsContextError::UnauthorizedWithSource(
                ServerFailure::new("get_session_json", "session DID is invalid").with_source(err),
            )
        })?;
        let account = self
            .load_account(did_obj.as_str())?
            .ok_or(PdsContextError::NotFound)?;
        let mut fields = vec![
            (
                "did".into(),
                JsonValue::Str(account.did.as_str().to_owned()),
            ),
            (
                "handle".into(),
                JsonValue::Str(account.handle.as_str().to_owned()),
            ),
        ];
        if let Some(email) = &account.email {
            fields.push(("email".into(), JsonValue::Str(email.clone())));
        }
        Ok(JsonValue::Obj(fields))
    }

    pub(crate) fn did_for_session_token(
        &self,
        token: &str,
        required_scope: Option<&str>,
    ) -> Result<String, PdsContextError> {
        let claims = self.token_issuer.verify(token).map_err(|err| {
            PdsContextError::UnauthorizedWithSource(
                ServerFailure::new("did_for_session_token", "token verification failed")
                    .with_source(err),
            )
        })?;
        if required_scope.is_some_and(|expected| claims.raw_scope != expected) {
            return Err(PdsContextError::Unauthorized);
        }
        let session = self
            .store
            .get_session(
                &session_store_key(token)
                    .map_err(crate::content_hash::internal("session key digest failed"))?,
            )
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("did_for_session_token", "session loading failed")
                        .with_source(error),
                )
            })?
            .ok_or(PdsContextError::Unauthorized)?;
        let stored_did = crate::contracts::parse_exact_json_bytes(&session)
            .ok()
            .and_then(|value| {
                value
                    .get("did")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
            })
            .ok_or(PdsContextError::Unauthorized)?;
        if stored_did != claims.sub {
            return Err(PdsContextError::Unauthorized);
        }
        let account = self
            .load_account(&claims.sub)?
            .ok_or(PdsContextError::Unauthorized)?;
        if account.credentials_revoked {
            return Err(PdsContextError::Unauthorized);
        }
        if !account.permits_bearer_session() {
            return Err(PdsContextError::Forbidden);
        }
        Ok(claims.sub)
    }

    pub(crate) fn delete_sessions_for_did_str(&mut self, did: &str) -> Result<(), PdsContextError> {
        let did_obj = Did::new(did).map_err(|err| {
            PdsContextError::Internal(
                ServerFailure::new("delete_sessions_for_did_str", "invalid session DID")
                    .with_source(err),
            )
        })?;
        let _ = self
            .store
            .transact(
                crate::write_transaction::Operation::SessionDeletion,
                crate::write_transaction::TransactionTarget::Account(did_obj),
                |view| crate::write_transaction::session::decide_session_deletion(view, did),
            )
            .map_err(crate::store_adapter::transaction_failure_to_persistence)
            .map_err(|e| {
                PdsContextError::Internal(
                    ServerFailure::new("delete_sessions_for_did_str", "session deletion failed")
                        .with_source(e),
                )
            })?;
        Ok(())
    }
}

pub(crate) use neco_atproto_server_core::state::mutation_err_to_pds as mutation_err;

impl PdsContext for PdsCore {
    fn create_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: Option<&str>,
        record: &JsonValue,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
    ) -> Result<CreateRecordOutput, PdsContextError> {
        crate::repo_ops::create_record(
            self,
            repo,
            collection,
            rkey,
            record,
            validate_mode,
            validator,
        )
    }
    fn get_record(
        &self,
        repo: &Did,
        collection: &str,
        rkey: &str,
    ) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::get_record(self, repo, collection, rkey)
    }
    fn put_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: &str,
        record: &JsonValue,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
    ) -> Result<CreateRecordOutput, PdsContextError> {
        crate::repo_ops::put_record(
            self,
            repo,
            collection,
            rkey,
            record,
            validate_mode,
            validator,
        )
    }
    fn delete_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: &str,
    ) -> Result<(), PdsContextError> {
        crate::repo_ops::delete_record(self, repo, collection, rkey)
    }
    fn list_records(
        &self,
        repo: &Did,
        collection: &str,
        limit: Option<usize>,
        cursor: Option<&str>,
        reverse: bool,
    ) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::list_records(self, repo, collection, limit, cursor, reverse)
    }
    fn list_repository_dids(&self) -> Result<Vec<Did>, PdsContextError> {
        let all = self.store.all_accounts().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("list_repository_dids", "accounts loading failed")
                    .with_source(error),
            )
        })?;
        let mut repositories = Vec::with_capacity(all.len());
        for bytes in all {
            repositories.push(Self::decode_account_bytes(&bytes)?.did);
        }
        repositories.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        Ok(repositories)
    }
    fn list_notifications(
        &self,
        did: &Did,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<JsonValue, PdsContextError> {
        if limit == 0 {
            return Err(PdsContextError::InvalidRequest(ServerFailure::new(
                "list_notifications",
                "notification limit must be positive",
            )));
        }
        let mut notifications = self
            .store
            .read(|view| {
                view.get_kv(crate::storage_ports::TABLE_NOTIFICATIONS, did.as_str())?
                    .map(|bytes| {
                        serde_json::from_slice::<Vec<crate::persistent_state::StoredNotification>>(
                            &bytes,
                        )
                        .map_err(|err| {
                            crate::persistent_state::PersistenceFailure::decode_with_source(
                                "decode notifications",
                                did.as_str(),
                                err,
                            )
                        })
                    })
                    .transpose()
                    .map(Option::unwrap_or_default)
            })
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("list_notifications", "notification state lock failed")
                        .with_source(error),
                )
            })?
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("list_notifications", "notification loading failed")
                        .with_source(error),
                )
            })?;
        notifications.sort_by(|left, right| {
            right
                .indexed_at
                .cmp(&left.indexed_at)
                .then_with(|| right.uri.cmp(&left.uri))
        });
        let start = match cursor {
            None => 0,
            Some(cursor) => notifications
                .iter()
                .position(|notification| notification.identity() == cursor)
                .map(|index| index + 1)
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "list_notifications",
                        "notification cursor is invalid",
                    ))
                })?,
        };
        let has_next = start.saturating_add(limit) < notifications.len();
        let page = notifications
            .into_iter()
            .skip(start)
            .take(limit)
            .collect::<Vec<_>>();
        let next = has_next
            .then(|| {
                page.last()
                    .map(crate::persistent_state::StoredNotification::identity)
            })
            .flatten();
        let mut values = Vec::with_capacity(page.len());
        for notification in page {
            let record = crate::contracts::parse_exact_json_bytes(&notification.record).map_err(
                |error| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "list_notifications",
                            "notification record decoding failed",
                        )
                        .with_source(error),
                    )
                },
            )?;
            let mut fields = vec![
                ("uri".to_owned(), JsonValue::Str(notification.uri)),
                ("cid".to_owned(), JsonValue::Str(notification.cid)),
                (
                    "author".to_owned(),
                    JsonValue::Obj(vec![
                        ("did".to_owned(), JsonValue::Str(notification.actor_did)),
                        (
                            "handle".to_owned(),
                            JsonValue::Str(notification.actor_handle),
                        ),
                    ]),
                ),
                ("reason".to_owned(), JsonValue::Str(notification.reason)),
                ("record".to_owned(), record),
                ("isRead".to_owned(), JsonValue::Bool(notification.is_read)),
                (
                    "indexedAt".to_owned(),
                    JsonValue::Str(notification.indexed_at),
                ),
            ];
            if let Some(subject) = notification.reason_subject {
                fields.push(("reasonSubject".to_owned(), JsonValue::Str(subject)));
            }
            values.push(JsonValue::Obj(fields));
        }
        let mut output = vec![("notifications".to_owned(), JsonValue::Arr(values))];
        if let Some(cursor) = next {
            output.push(("cursor".to_owned(), JsonValue::Str(cursor)));
        }
        Ok(JsonValue::Obj(output))
    }

    fn upload_blob_typed(
        &mut self,
        data: &[u8],
        mime: &str,
    ) -> Result<UploadBlobOutput, PdsContextError> {
        crate::blob_ops::upload_blob_typed(self, data, mime)
    }
    fn get_blob_typed(&self, cid: &Cid) -> Result<Vec<u8>, PdsContextError> {
        crate::blob_ops::get_blob_typed(self, cid)
    }

    fn resolve_handle_typed(&self, handle: &Handle) -> Result<Did, PdsContextError> {
        crate::repo_ops::resolve_handle_typed(self, handle)
    }

    fn describe_repo_typed(&self, repo: &str) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::describe_repo_typed(self, repo)
    }

    fn apply_writes_typed(
        &mut self,
        input: ApplyWritesInput,
    ) -> Result<ApplyWritesOutput, RepositoryOperationFailure> {
        crate::repo_ops::apply_writes_typed(self, input)
    }
    fn sync_get_record_typed(
        &self,
        input: &SyncGetRecordInput,
    ) -> Result<(Vec<u8>, RecordProofOutcome), RepositoryOperationFailure> {
        crate::repo_ops::sync_get_record_typed(self, input)
    }
    fn get_repo_typed(&self, did: &Did) -> Result<Vec<u8>, PdsContextError> {
        crate::repo_ops::get_repo_typed(self, did)
    }

    fn validate_handle(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::validate_handle(self, input)
    }
    fn check_handle_uniqueness(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::check_handle_uniqueness(self, input)
    }
    fn generate_did(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::generate_did(self, input)
    }
    fn hash(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::hash(self, input)
    }
    fn store_account(&mut self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::store_account(self, input)
    }
    fn verify_invite_code(&self, code: Option<&str>) -> Result<(), PdsContextError> {
        let admission = crate::admin::InviteAdmission::from_settings(
            self.admin_config.invite_code_required,
            code,
        );
        let outcome = crate::admin::InviteLedger::new(&self.store)
            .admit("", &admission)
            .map_err(PdsContextError::Internal)?;
        match outcome {
            Ok(_) => Ok(()),
            Err(rejection) => Err(PdsContextError::InvalidInviteCode(rejection)),
        }
    }
    fn validate_credentials(&mut self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::validate_credentials(self, input)
    }
    fn get_account(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::get_account(self, input)
    }

    fn get_session_info(&self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::session::get_session_info(self, input)
    }
    fn issue_session_pair(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::session::issue_session_pair(self, input)
    }
    fn issue_session_pair_for_did(
        &mut self,
        input: &JsonValue,
    ) -> Result<JsonValue, PdsContextError> {
        crate::session::issue_session_pair_for_did(self, input)
    }
    fn delete_sessions_for_did(&mut self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::session::delete_sessions_for_did(self, input)
    }
    fn get_session_account_json(
        &mut self,
        input: &JsonValue,
    ) -> Result<JsonValue, PdsContextError> {
        crate::session::get_session_account_json(self, input)
    }

    fn describe_server(&self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::session::describe_server(self, input)
    }
    fn resolve_handle(&self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::resolve_handle(self, input)
    }

    fn get_blob(&self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::blob_ops::get_blob(self, input)
    }
    fn get_repo(&self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::get_repo(self, input)
    }
    fn upload_blob(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::blob_ops::upload_blob(self, input)
    }

    fn extension(&self, type_id: TypeId) -> Option<&(dyn Any + Send + Sync)> {
        self.extensions.get(&type_id).map(|b| b.as_ref())
    }
    fn extension_mut(&mut self, type_id: TypeId) -> Option<&mut (dyn Any + Send + Sync)> {
        self.extensions.get_mut(&type_id).map(|b| b.as_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::testing::{
        test_plc_signer, FixturePlcDirectory, FixtureRepositorySecurity,
    };
    use crate::plc_directory::PlcDirectoryPort;
    use neco_atproto_identity::failure::IdentityFailure;
    use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
    use neco_atproto_identity::resolver::{ResolutionEnvironment, ResolvingIdentity};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct LockCheckingPlcDirectory {
        inner: FixturePlcDirectory,
        resolver: Arc<std::sync::Mutex<dyn IdentityResolver + Send>>,
        store: PdsStoreAdapter,
        checked_during_submit: Arc<AtomicBool>,
    }

    impl PlcDirectoryPort for LockCheckingPlcDirectory {
        fn submit_operation(
            &self,
            did: &Did,
            operation: &SignedPlcOperation,
        ) -> Result<String, IdentityFailure> {
            let resolver_guard = self
                .resolver
                .try_lock()
                .expect("resolver mutex must be released during submit_operation");
            drop(resolver_guard);
            self.store
                .read(|view| view.last_seq())
                .expect("store read")
                .expect("last seq");
            self.checked_during_submit.store(true, Ordering::SeqCst);
            self.inner.submit_operation(did, operation)
        }

        fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
            self.inner.current_state(did)
        }

        fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
            self.inner.audit_cids(did)
        }
    }

    #[test]
    fn generate_plc_did_releases_resolver_and_store_guards_during_submit_io() {
        let store = PdsStoreAdapter::new().expect("store");
        let directory = FixturePlcDirectory::default();
        let resolver: Arc<std::sync::Mutex<dyn IdentityResolver + Send>> =
            Arc::new(std::sync::Mutex::new(ResolvingIdentity::new(
                directory.clone(),
                ResolutionEnvironment::Development,
            )));
        let checked_during_submit = Arc::new(AtomicBool::new(false));
        let lock_checking_directory = Arc::new(LockCheckingPlcDirectory {
            inner: directory,
            resolver: Arc::clone(&resolver),
            store: store.clone(),
            checked_during_submit: Arc::clone(&checked_during_submit),
        });
        let fixture = FixtureRepositorySecurity::new();
        let contracts = crate::contracts::PdsContracts::embedded().expect("contracts");
        let mut core = PdsCore::new_with_store(
            Did::new("did:web:pds.example").expect("server did"),
            "https://pds.example".to_owned(),
            PdsTokenIssuer::new([0x42; 32]),
            store,
            crate::signing::RepositorySigningService::new(
                Arc::new(fixture.clone()),
                Arc::new(fixture),
            ),
            contracts,
        )
        .expect("core");
        core.plc_signer = Some(Arc::new(test_plc_signer()));
        core.plc_directory = Some(lock_checking_directory);
        core.identity_resolver = Some(resolver);

        let handle = Handle::new("alice.test").expect("handle");
        let env = core.plc_genesis_env().expect("env");
        let mut prepared =
            prepare_plc_genesis(&env, &handle, "correct horse battery staple", None, None)
                .expect("prepare plc genesis");
        assert!(matches!(
            submit_plc_genesis(&env, &mut prepared, false).expect("submit plc genesis"),
            SubmitPlcGenesisOutcome::Ready
        ));
        let did = prepared.did;
        assert!(did.as_str().starts_with("did:plc:"));
        assert!(checked_during_submit.load(Ordering::SeqCst));
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn plc_submitting_pause_allows_concurrent_resolver_and_store_guards() {
        let store = PdsStoreAdapter::new().expect("store");
        let directory = FixturePlcDirectory::default();
        let resolver: Arc<std::sync::Mutex<dyn IdentityResolver + Send>> =
            Arc::new(std::sync::Mutex::new(ResolvingIdentity::new(
                directory.clone(),
                ResolutionEnvironment::Development,
            )));
        let submissions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        struct CountingDirectory {
            inner: FixturePlcDirectory,
            submissions: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl PlcDirectoryPort for CountingDirectory {
            fn submit_operation(
                &self,
                did: &Did,
                operation: &SignedPlcOperation,
            ) -> Result<String, IdentityFailure> {
                self.submissions.fetch_add(1, Ordering::SeqCst);
                self.inner.submit_operation(did, operation)
            }
            fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
                self.inner.current_state(did)
            }

            fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
                self.inner.audit_cids(did)
            }
        }
        let fixture = FixtureRepositorySecurity::new();
        let contracts = crate::contracts::PdsContracts::embedded().expect("contracts");
        let mut core = PdsCore::new_with_store(
            Did::new("did:web:pds.example").expect("server did"),
            "https://pds.example".to_owned(),
            PdsTokenIssuer::new([0x42; 32]),
            store.clone(),
            crate::signing::RepositorySigningService::new(
                Arc::new(fixture.clone()),
                Arc::new(fixture),
            ),
            contracts,
        )
        .expect("core");
        core.plc_signer = Some(Arc::new(test_plc_signer()));
        core.plc_directory = Some(Arc::new(CountingDirectory {
            inner: directory,
            submissions: Arc::clone(&submissions),
        }));
        core.identity_resolver = Some(Arc::clone(&resolver));

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
        let target_tid = Arc::new(std::sync::OnceLock::new());
        let target_tid_hook = Arc::clone(&target_tid);
        let _hook = install_pause_hook(move |point| {
            let matches_thread = target_tid_hook
                .get()
                .is_some_and(|tid| *tid == std::thread::current().id());
            if matches_thread && point == PausePoint::PlcSubmitting {
                let _ = entered_tx.send(());
                let rx = release_rx.lock().expect("release rx lock");
                let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
            }
        });

        let handle = Handle::new("paused-plc.test").expect("handle");
        let target_tid_worker = Arc::clone(&target_tid);
        let worker = std::thread::spawn(move || {
            let _ = target_tid_worker.set(std::thread::current().id());
            let env = core.plc_genesis_env()?;
            let mut prepared =
                prepare_plc_genesis(&env, &handle, "correct horse battery staple", None, None)?;
            match submit_plc_genesis(&env, &mut prepared, false)? {
                SubmitPlcGenesisOutcome::Ready => Ok(prepared.did),
                SubmitPlcGenesisOutcome::PermanentlyRejected { .. } => {
                    Err(PdsContextError::Internal(ServerFailure::new(
                        "plc_submitting_pause_allows_concurrent_resolver_and_store_guards",
                        "unexpected rejection",
                    )))
                }
            }
        });
        entered_rx.recv().expect("entered PlcSubmitting");

        let resolver_guard = resolver
            .try_lock()
            .expect("resolver mutex must be free while PlcSubmitting");
        drop(resolver_guard);
        let seq = store
            .read(|view| view.last_seq())
            .expect("store read during PlcSubmitting")
            .expect("last seq");
        assert_eq!(seq, 0);

        release_tx.send(()).expect("release PlcSubmitting");
        let did = worker.join().expect("join").expect("generate plc did");
        assert!(did.as_str().starts_with("did:plc:"));
        assert_eq!(submissions.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn decode_account_bytes_requires_valid_indexed_at_datetime() {
        let did = Did::new("did:plc:decodeindexed000000000000").expect("valid did");
        let declaration =
            crate::account_lifecycle::AccountDeclaration::initial(did.clone(), "https://pds.test")
                .expect("declaration");

        let valid_bytes = serde_json::to_vec(&serde_json::json!({
            "did": did.as_str(),
            "handle": "indexed.test",
            "email": "indexed@example.test",
            "passwordHash": "hash",
            "indexedAt": "2026-07-17T00:00:00Z",
            "stateDeclaration": declaration,
        }))
        .expect("valid json");
        let account = PdsCore::decode_account_bytes(&valid_bytes).expect("decode valid account");
        assert_eq!(account.indexed_at, "2026-07-17T00:00:00Z");
        assert_eq!(account.email.as_deref(), Some("indexed@example.test"));

        let missing_bytes = serde_json::to_vec(&serde_json::json!({
            "did": did.as_str(),
            "handle": "indexed.test",
            "passwordHash": "hash",
            "stateDeclaration": declaration,
        }))
        .expect("missing json");
        assert!(PdsCore::decode_account_bytes(&missing_bytes).is_err());

        let invalid_bytes = serde_json::to_vec(&serde_json::json!({
            "did": did.as_str(),
            "handle": "indexed.test",
            "passwordHash": "hash",
            "indexedAt": "not-a-datetime",
            "stateDeclaration": declaration,
        }))
        .expect("invalid json");
        assert!(PdsCore::decode_account_bytes(&invalid_bytes).is_err());
    }
}
